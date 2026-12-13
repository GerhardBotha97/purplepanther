package api

import (
	"bytes"
	"net/http"
	"strings"

	"github.com/purplepanther/purplepanther/internal/auth"
	"github.com/purplepanther/purplepanther/internal/store"
)

const maxIdempotentBody = 1 << 20

func (s *Server) withIdempotency(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions ||
			!strings.HasPrefix(r.URL.Path, "/api/v1/") ||
			r.URL.Path == "/api/v1/auth/login" ||
			r.URL.Path == "/api/v1/webhooks/github" {
			next.ServeHTTP(w, r)
			return
		}
		key := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
		if key == "" {
			next.ServeHTTP(w, r)
			return
		}
		if len(key) > 128 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Idempotency-Key is too long"})
			return
		}
		principal, ok := auth.FromContext(r.Context())
		if !ok {
			next.ServeHTTP(w, r)
			return
		}
		stored, found, err := s.store.GetIdempotentResponse(r.Context(), key, principal.ID, r.Method, r.URL.Path)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "idempotency lookup failed"})
			return
		}
		if found {
			replay(w, stored)
			return
		}

		buffer := &bufferedResponse{header: make(http.Header), status: http.StatusOK}
		next.ServeHTTP(buffer, r)
		if buffer.status >= 500 || buffer.body.Len() > maxIdempotentBody {
			buffer.flush(w)
			return
		}
		response := store.IdempotentResponse{
			Status:      buffer.status,
			ContentType: buffer.header.Get("Content-Type"),
			Body:        append([]byte(nil), buffer.body.Bytes()...),
		}
		inserted, saveErr := s.store.SaveIdempotentResponse(r.Context(), key, principal.ID, r.Method, r.URL.Path, response)
		if saveErr != nil {
			buffer.flush(w)
			return
		}
		if !inserted {
			if existing, ok, err := s.store.GetIdempotentResponse(r.Context(), key, principal.ID, r.Method, r.URL.Path); err == nil && ok {
				replay(w, existing)
				return
			}
		}
		buffer.flush(w)
	})
}

func replay(w http.ResponseWriter, response store.IdempotentResponse) {
	if response.ContentType != "" {
		w.Header().Set("Content-Type", response.ContentType)
	}
	w.Header().Set("Idempotent-Replayed", "true")
	w.WriteHeader(response.Status)
	_, _ = w.Write(response.Body)
}

type bufferedResponse struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (b *bufferedResponse) Header() http.Header { return b.header }
func (b *bufferedResponse) WriteHeader(status int) {
	b.status = status
}
func (b *bufferedResponse) Write(data []byte) (int, error) {
	return b.body.Write(data)
}
func (b *bufferedResponse) flush(w http.ResponseWriter) {
	for key, values := range b.header {
		for _, value := range values {
			w.Header().Add(key, value)
		}
	}
	w.WriteHeader(b.status)
	_, _ = w.Write(b.body.Bytes())
}
