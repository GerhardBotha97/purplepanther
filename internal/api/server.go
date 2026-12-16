package api

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/purplepanther/purplepanther/internal/aisast"
	"github.com/purplepanther/purplepanther/internal/auth"
	"github.com/purplepanther/purplepanther/internal/config"
	"github.com/purplepanther/purplepanther/internal/ecosystem"
	"github.com/purplepanther/purplepanther/internal/github"
	"github.com/purplepanther/purplepanther/internal/jobs"
	"github.com/purplepanther/purplepanther/internal/secret"
	"github.com/purplepanther/purplepanther/internal/store"
	"github.com/purplepanther/purplepanther/internal/version"
)

// Server exposes the HTTP API and the console.
type Server struct {
	cfg          config.Config
	store        *store.Store
	log          *slog.Logger
	github       *github.Client
	auth         *auth.Manager
	limiter      *rateLimiter
	loginLimiter *loginLimiter
	box          *secret.Box
}

// New creates an API server.
func New(cfg config.Config, st *store.Store, log *slog.Logger, gh *github.Client, authManager *auth.Manager, box *secret.Box) *Server {
	if authManager == nil {
		authManager = auth.NewManager(nil, false, auth.RoleAdmin)
	}
	return &Server{cfg: cfg, store: st, log: log, github: gh, auth: authManager, limiter: newRateLimiter(), loginLimiter: newLoginLimiter(), box: box}
}

// Handler returns the complete HTTP handler stack.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.health)
	mux.HandleFunc("GET /readyz", s.ready)
	mux.HandleFunc("GET /api/v1/version", s.version)
	mux.HandleFunc("GET /api/v1/openapi.yaml", s.openAPI)
	mux.HandleFunc("POST /api/v1/auth/login", s.login)
	mux.HandleFunc("POST /api/v1/auth/logout", s.requireRole(auth.RoleViewer, s.logout))
	mux.HandleFunc("POST /api/v1/auth/password", s.requireRole(auth.RoleViewer, s.changePassword))
	mux.HandleFunc("GET /api/v1/auth/sessions", s.requireRole(auth.RoleViewer, s.listSessions))
	mux.HandleFunc("DELETE /api/v1/auth/sessions/{id}", s.requireRole(auth.RoleViewer, s.revokeSession))
	mux.HandleFunc("GET /api/v1/auth/me", s.requireRole(auth.RoleViewer, s.me))
	mux.HandleFunc("GET /api/v1/users", s.requireRole(auth.RoleAdmin, s.listUsers))
	mux.HandleFunc("POST /api/v1/users", s.requireRole(auth.RoleAdmin, s.createUser))
	mux.HandleFunc("PATCH /api/v1/users/{id}", s.requireRole(auth.RoleAdmin, s.updateUser))
	mux.HandleFunc("DELETE /api/v1/users/{id}", s.requireRole(auth.RoleAdmin, s.deleteUser))
	mux.HandleFunc("GET /api/v1/overview", s.requireRole(auth.RoleViewer, s.overview))
	mux.HandleFunc("GET /api/v1/repositories", s.requireRole(auth.RoleViewer, s.repositories))
	mux.HandleFunc("GET /api/v1/repositories/{id}", s.requireRole(auth.RoleViewer, s.repositoryDetail))
	mux.HandleFunc("GET /api/v1/repositories/{id}/profile", s.requireRole(auth.RoleViewer, s.repositoryProfile))
	mux.HandleFunc("GET /api/v1/repositories/{id}/graph", s.requireRole(auth.RoleViewer, s.repositoryGraph))
	mux.HandleFunc("POST /api/v1/repositories/{id}/graph", s.requireRole(auth.RoleMaintainer, s.enqueueRepositoryGraph))
	mux.HandleFunc("POST /api/v1/repositories/{id}/scan", s.requireRole(auth.RoleMaintainer, s.enqueueRepositoryScan))
	mux.HandleFunc("GET /api/v1/ecosystems", s.requireRole(auth.RoleViewer, s.ecosystems))
	mux.HandleFunc("GET /api/v1/pull-requests", s.requireRole(auth.RoleViewer, s.pullRequests))
	mux.HandleFunc("GET /api/v1/remediations", s.requireRole(auth.RoleViewer, s.remediations))
	mux.HandleFunc("GET /api/v1/remediations/{id}", s.requireRole(auth.RoleViewer, s.remediationDetail))
	mux.HandleFunc("GET /api/v1/remediations/{id}/fix-prompt", s.requireRole(auth.RoleViewer, s.remediationFixPrompt))
	mux.HandleFunc("POST /api/v1/remediations/{id}/request", s.requireRole(auth.RoleMaintainer, s.requestRemediation))
	mux.HandleFunc("GET /api/v1/remediations/{id}/action", s.remediationAction)
	mux.HandleFunc("GET /api/v1/remediations/{id}/copy-fix", s.remediationCopyFixPage)
	mux.HandleFunc("GET /api/v1/integrations/github", s.requireRole(auth.RoleAdmin, s.githubIntegration))
	mux.HandleFunc("POST /api/v1/integrations/github/sync", s.requireRole(auth.RoleAdmin, s.syncGitHubIntegration))
	mux.HandleFunc("GET /api/v1/repositories/{id}/settings", s.requireRole(auth.RoleViewer, s.repositorySettings))
	mux.HandleFunc("PUT /api/v1/repositories/{id}/settings", s.requireRole(auth.RoleAdmin, s.updateRepositorySettings))
	mux.HandleFunc("GET /api/v1/repositories/{id}/verification", s.requireRole(auth.RoleViewer, s.repositoryVerification))
	mux.HandleFunc("PUT /api/v1/repositories/{id}/verification", s.requireRole(auth.RoleAdmin, s.updateRepositoryVerification))
	mux.HandleFunc("GET /api/v1/repositories/{id}/verification/runs", s.requireRole(auth.RoleViewer, s.repositoryVerificationRuns))
	mux.HandleFunc("GET /api/v1/findings", s.requireRole(auth.RoleViewer, s.findings))
	mux.HandleFunc("GET /api/v1/findings/{id}", s.requireRole(auth.RoleViewer, s.findingDetail))
	mux.HandleFunc("PATCH /api/v1/findings/{id}", s.requireRole(auth.RoleMaintainer, s.updateFinding))
	mux.HandleFunc("PATCH /api/v1/findings/bulk", s.requireRole(auth.RoleMaintainer, s.bulkUpdateFindings))
	mux.HandleFunc("GET /api/v1/audit-events", s.requireRole(auth.RoleAdmin, s.auditEvents))
	mux.HandleFunc("GET /api/v1/audit-events/export", s.requireRole(auth.RoleAdmin, s.exportAuditEvents))
	mux.HandleFunc("POST /api/v1/maintenance/retention", s.requireRole(auth.RoleAdmin, s.runRetention))
	mux.HandleFunc("GET /api/v1/settings", s.requireRole(auth.RoleViewer, s.settings))
	mux.HandleFunc("PUT /api/v1/settings/pr-blocking", s.requireRole(auth.RoleAdmin, s.updateBlockingPolicy))
	mux.HandleFunc("GET /api/v1/review-guidance", s.requireRole(auth.RoleViewer, s.reviewGuidance))
	mux.HandleFunc("PUT /api/v1/review-guidance", s.requireRole(auth.RoleMaintainer, s.updateReviewGuidance))
	mux.HandleFunc("GET /api/v1/model-settings", s.requireRole(auth.RoleAdmin, s.modelSettings))
	mux.HandleFunc("PUT /api/v1/model-settings", s.requireRole(auth.RoleAdmin, s.updateModelSettings))
	mux.HandleFunc("POST /api/v1/model-settings/models", s.requireRole(auth.RoleAdmin, s.listModelOptions))
	mux.HandleFunc("GET /api/v1/jobs", s.requireRole(auth.RoleMaintainer, s.jobs))
	mux.HandleFunc("GET /api/v1/ai-runs", s.requireRole(auth.RoleMaintainer, s.aiRuns))
	mux.HandleFunc("GET /api/v1/scan-runs", s.requireRole(auth.RoleViewer, s.scanRuns))
	mux.HandleFunc("GET /api/v1/advisory-sync", s.requireRole(auth.RoleMaintainer, s.advisorySyncRuns))
	mux.HandleFunc("GET /api/v1/dependencies", s.requireRole(auth.RoleViewer, s.dependencies))
	mux.HandleFunc("GET /api/v1/sboms", s.requireRole(auth.RoleViewer, s.sboms))
	mux.HandleFunc("GET /api/v1/sboms/{id}", s.requireRole(auth.RoleViewer, s.downloadSBOM))
	mux.HandleFunc("GET /api/v1/licenses", s.requireRole(auth.RoleViewer, s.licenses))
	mux.HandleFunc("GET /api/v1/tokens", s.requireRole(auth.RoleAdmin, s.listTokens))
	mux.HandleFunc("POST /api/v1/tokens", s.requireRole(auth.RoleAdmin, s.createToken))
	mux.HandleFunc("DELETE /api/v1/tokens/{id}", s.requireRole(auth.RoleAdmin, s.revokeToken))
	if s.cfg.GitHubWebhookSecret != "" {
		mux.HandleFunc("POST /api/v1/webhooks/github", s.githubWebhook)
	}
	if s.cfg.DevMode {
		mux.HandleFunc("POST /api/v1/dev/jobs/noop", s.requireRole(auth.RoleAdmin, s.enqueueNoop))
		mux.HandleFunc("POST /api/v1/dev/demo-scan", s.requireRole(auth.RoleMaintainer, s.enqueueDemoScan))
	}
	mux.Handle("/", s.static())

	var handler http.Handler = mux
	handler = s.withIdempotency(handler)
	handler = s.withRateLimit(handler)
	handler = s.withAuth(handler)
	handler = s.withCORS(handler)
	handler = s.withLogging(handler)
	return handler
}

func (s *Server) withAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodOptions || isPublicPath(r.URL.Path) {
			next.ServeHTTP(w, r)
			return
		}
		principal, err := s.auth.Authenticate(r.Context(), r)
		if err != nil {
			w.Header().Set("WWW-Authenticate", "Bearer")
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "authentication required"})
			return
		}
		if principal.AuthType == "cookie_session" && r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions {
			csrfCookie, cookieErr := r.Cookie(auth.CSRFCookieName)
			headerToken := r.Header.Get(auth.CSRFHeaderName)
			if cookieErr != nil || csrfCookie.Value == "" || headerToken == "" ||
				subtle.ConstantTimeCompare([]byte(csrfCookie.Value), []byte(headerToken)) != 1 {
				writeJSON(w, http.StatusForbidden, map[string]string{"error": "csrf token required"})
				return
			}
		}
		next.ServeHTTP(w, r.WithContext(auth.WithPrincipal(r.Context(), principal)))
	})
}

func (s *Server) requireRole(required auth.Role, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		principal, ok := auth.FromContext(r.Context())
		if !ok {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "authentication required"})
			return
		}
		if !principal.Can(required) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "insufficient role", "required": string(required)})
			return
		}
		next(w, r)
	}
}

func isPublicPath(path string) bool {
	switch path {
	case "/healthz", "/readyz", "/api/v1/version", "/api/v1/openapi.yaml", "/api/v1/webhooks/github", "/api/v1/auth/login":
		return true
	}
	for _, suffix := range []string{"/action", "/copy-fix"} {
		if strings.HasPrefix(path, "/api/v1/remediations/") && strings.HasSuffix(path, suffix) {
			rest := strings.TrimPrefix(path, "/api/v1/remediations/")
			rest = strings.TrimSuffix(rest, suffix)
			if rest != "" && !strings.Contains(rest, "/") {
				return true
			}
		}
	}
	return !strings.HasPrefix(path, "/api/")
}

func (s *Server) me(w http.ResponseWriter, r *http.Request) {
	principal, _ := auth.FromContext(r.Context())
	writeJSON(w, http.StatusOK, principal)
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid login request"})
		return
	}
	client := r.RemoteAddr
	if host, _, splitErr := net.SplitHostPort(client); splitErr == nil {
		client = host
	}
	limitKey := client + "|" + strings.ToLower(strings.TrimSpace(body.Username))
	if allowed, wait := s.loginLimiter.allow(limitKey); !allowed {
		seconds := int(wait.Seconds())
		if seconds < 1 {
			seconds = 1
		}
		w.Header().Set("Retry-After", strconv.Itoa(seconds))
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many login attempts; try again later"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	principal, token, err := s.auth.Login(ctx, body.Username, body.Password)
	if err != nil {
		s.loginLimiter.fail(limitKey)
		status := http.StatusUnauthorized
		if errors.Is(err, auth.ErrDisabledUser) {
			status = http.StatusForbidden
		}
		writeJSON(w, status, map[string]string{"error": "invalid username or password"})
		return
	}
	s.loginLimiter.reset(limitKey)
	csrfBytes := make([]byte, 32)
	if _, randErr := rand.Read(csrfBytes); randErr != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to start session"})
		return
	}
	csrfToken := base64.RawURLEncoding.EncodeToString(csrfBytes)
	secureCookie := strings.HasPrefix(strings.ToLower(s.cfg.PublicURL), "https://") ||
		r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
	maxAge := int((12 * time.Hour).Seconds())
	http.SetCookie(w, &http.Cookie{
		Name: auth.SessionCookieName, Value: token, Path: "/", MaxAge: maxAge,
		HttpOnly: true, Secure: secureCookie, SameSite: http.SameSiteLaxMode,
	})
	http.SetCookie(w, &http.Cookie{
		Name: auth.CSRFCookieName, Value: csrfToken, Path: "/", MaxAge: maxAge,
		HttpOnly: false, Secure: secureCookie, SameSite: http.SameSiteLaxMode,
	})
	writeJSON(w, http.StatusOK, map[string]any{"token": token, "csrf_token": csrfToken, "user": principal})
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	header := strings.TrimSpace(r.Header.Get("Authorization"))
	token := strings.TrimSpace(strings.TrimPrefix(header, "Bearer "))
	if token == "" {
		if cookie, err := r.Cookie(auth.SessionCookieName); err == nil {
			token = strings.TrimSpace(cookie.Value)
		}
	}
	if token != "" && strings.HasPrefix(token, "ps_") {
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		if err := s.auth.RevokeSession(ctx, token); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "logout failed"})
			return
		}
	}
	http.SetCookie(w, &http.Cookie{Name: auth.SessionCookieName, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteLaxMode})
	http.SetCookie(w, &http.Cookie{Name: auth.CSRFCookieName, Value: "", Path: "/", MaxAge: -1, SameSite: http.SameSiteLaxMode})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) changePassword(w http.ResponseWriter, r *http.Request) {
	var body struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid password request"})
		return
	}
	principal, _ := auth.FromContext(r.Context())
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	if err := s.auth.ChangePassword(ctx, principal, body.CurrentPassword, body.NewPassword); err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, auth.ErrInvalidCredentials) || errors.Is(err, auth.ErrUnauthenticated) {
			status = http.StatusUnauthorized
		}
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) listSessions(w http.ResponseWriter, r *http.Request) {
	principal, _ := auth.FromContext(r.Context())
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	sessions, err := s.store.ListUserSessions(ctx, principal.ID)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "sessions unavailable"})
		return
	}
	for i := range sessions {
		sessions[i].Current = sessions[i].ID == principal.SessionID
	}
	if sessions == nil {
		sessions = []auth.UserSession{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"sessions": sessions})
}

func (s *Server) revokeSession(w http.ResponseWriter, r *http.Request) {
	principal, _ := auth.FromContext(r.Context())
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	if err := s.store.RevokeUserSessionByID(ctx, principal.ID, r.PathValue("id")); err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "session not found"})
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) listUsers(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	orgID, err := s.store.DefaultOrganizationID(ctx)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "organization unavailable"})
		return
	}
	users, err := s.store.ListUsers(ctx, orgID)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "users unavailable"})
		return
	}
	limit, offset := pageParams(r, 100)
	users = pageSlice(users, offset, limit)
	if users == nil {
		users = []store.User{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": users})
}

func (s *Server) createUser(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Username    string `json:"username"`
		DisplayName string `json:"display_name"`
		Email       string `json:"email"`
		Password    string `json:"password"`
		Role        string `json:"role"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid user request"})
		return
	}
	body.Username = strings.TrimSpace(body.Username)
	body.DisplayName = strings.TrimSpace(body.DisplayName)
	if err := auth.ValidateUsername(body.Username); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if body.DisplayName == "" {
		body.DisplayName = body.Username
	}
	role, ok := auth.ParseRole(body.Role)
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "role must be admin, maintainer, or viewer"})
		return
	}
	if err := auth.ValidatePassword(body.Password); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	hash, err := auth.HashPassword(body.Password)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "password hashing failed"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	orgID, err := s.store.DefaultOrganizationID(ctx)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "organization unavailable"})
		return
	}
	user, err := s.store.CreateLocalUser(ctx, orgID, body.Username, body.DisplayName, body.Email, hash, string(role))
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "username already exists"})
			return
		}
		s.log.Error("create user failed", "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "user creation failed"})
		return
	}
	principal, _ := auth.FromContext(r.Context())
	_ = s.store.RecordAuditEvent(ctx, orgID, principal.ID, "user.create", user.ID, map[string]any{"username": user.Username, "role": user.Role})
	writeJSON(w, http.StatusCreated, user)
}

func (s *Server) updateUser(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Role     string `json:"role"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid user update"})
		return
	}
	if body.Role == "" && body.Password == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "role or password is required"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	orgID, err := s.store.DefaultOrganizationID(ctx)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "organization unavailable"})
		return
	}
	userID := r.PathValue("id")
	principal, _ := auth.FromContext(r.Context())
	if body.Role != "" {
		role, ok := auth.ParseRole(body.Role)
		if !ok {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid role"})
			return
		}
		if err := s.store.UpdateUserRole(ctx, orgID, userID, string(role)); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		_ = s.store.RecordAuditEvent(ctx, orgID, principal.ID, "user.role", userID, map[string]any{"role": role})
	}
	if body.Password != "" {
		if err := auth.ValidatePassword(body.Password); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		hash, err := auth.HashPassword(body.Password)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "password hashing failed"})
			return
		}
		if err := s.store.ResetUserPassword(ctx, userID, hash); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		_ = s.store.RecordAuditEvent(ctx, orgID, principal.ID, "user.password", userID, map[string]any{})
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "updated"})
}

func (s *Server) deleteUser(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	orgID, err := s.store.DefaultOrganizationID(ctx)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "organization unavailable"})
		return
	}
	principal, _ := auth.FromContext(r.Context())
	userID := r.PathValue("id")
	if principal.ID == userID {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "you cannot delete your own account"})
		return
	}
	if err := s.store.DeleteUser(ctx, orgID, userID); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	_ = s.store.RecordAuditEvent(ctx, orgID, principal.ID, "user.delete", userID, map[string]any{})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) createToken(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name           string   `json:"name"`
		Role           string   `json:"role"`
		Repositories   []string `json:"repositories"`
		ExpiresInHours int      `json:"expires_in_hours"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid token request"})
		return
	}
	if strings.TrimSpace(body.Name) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "name is required"})
		return
	}
	role, ok := auth.ParseRole(body.Role)
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "role must be admin, maintainer, or viewer"})
		return
	}
	plain, hash, err := auth.NewToken()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "token generation failed"})
		return
	}
	var expiresAt *time.Time
	if body.ExpiresInHours > 0 {
		value := time.Now().Add(time.Duration(body.ExpiresInHours) * time.Hour)
		expiresAt = &value
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	orgID, err := s.store.DefaultOrganizationID(ctx)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "organization unavailable"})
		return
	}
	id, err := s.store.CreateAPIToken(ctx, orgID, body.Name, hash, string(role), body.Repositories, expiresAt)
	if err != nil {
		s.log.Error("create token failed", "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "token creation failed"})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"id":           id,
		"name":         body.Name,
		"role":         role,
		"repositories": body.Repositories,
		"token":        plain,
		"expires_at":   expiresAt,
	})
}

func (s *Server) listTokens(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	orgID, err := s.store.DefaultOrganizationID(ctx)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "organization unavailable"})
		return
	}
	limit, offset := pageParams(r, 100)
	out, err := s.store.ListAPITokens(ctx, orgID, limit+offset)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "tokens unavailable"})
		return
	}
	out = pageSlice(out, offset, limit)
	if out == nil {
		out = []store.APIToken{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"tokens": out})
}

func (s *Server) revokeToken(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	orgID, err := s.store.DefaultOrganizationID(ctx)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "organization unavailable"})
		return
	}
	if err := s.store.RevokeAPIToken(ctx, orgID, r.PathValue("id")); err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "token not found"})
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) health(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) ready(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	if err := s.store.Ping(ctx); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "unavailable", "error": "database"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ready"})
}

func (s *Server) version(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{
		"version": version.Version,
		"commit":  version.Commit,
	})
}

func (s *Server) overview(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	out, err := s.store.Overview(ctx, principalRepositories(r))
	if err != nil {
		s.log.Error("overview failed", "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "overview unavailable"})
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) repositories(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	limit, offset := pageParams(r, 100)
	out, err := s.store.ListRepositories(ctx, limit+offset, principalRepositories(r))
	if err != nil {
		s.log.Error("list repositories failed", "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "repositories unavailable"})
		return
	}
	out = pageSlice(out, offset, limit)
	if out == nil {
		out = []store.Repository{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"repositories": out})
}

func (s *Server) githubIntegration(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	installations, err := s.store.ListInstallations(ctx)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "installations unavailable"})
		return
	}
	if installations == nil {
		installations = []store.Installation{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"configured":    s.github != nil,
		"installations": installations,
	})
}

func (s *Server) syncGitHubIntegration(w http.ResponseWriter, r *http.Request) {
	if s.github == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "GitHub App is not configured"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	orgID, err := s.store.DefaultOrganizationID(ctx)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "organization unavailable"})
		return
	}
	installations, err := s.github.ListInstallations(ctx)
	if err != nil {
		s.log.Error("list GitHub installations failed", "error", err)
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	repoCount := 0
	var warnings []string
	for _, installation := range installations {
		localInstallationID, err := s.store.UpsertInstallation(ctx, orgID, installation.ID, installation.Account.Login, installation.Account.Type)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("installation %d: %v", installation.ID, err))
			continue
		}
		repos, err := s.github.ListInstallationRepositories(ctx, installation.ID)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("installation %d repositories: %v", installation.ID, err))
			continue
		}
		for _, repo := range repos {
			owner := repo.Owner.Login
			name := repo.Name
			if owner == "" || name == "" {
				if parts := strings.SplitN(repo.FullName, "/", 2); len(parts) == 2 {
					owner, name = parts[0], parts[1]
				}
			}
			if owner == "" || name == "" || repo.FullName == "" {
				continue
			}
			if _, err := s.store.UpsertRepository(ctx, orgID, localInstallationID, repo.ID, owner, name, repo.FullName, repo.DefaultBranch, repo.Private, repo.Archived); err != nil {
				warnings = append(warnings, fmt.Sprintf("%s: %v", repo.FullName, err))
				continue
			}
			repoCount++
		}
	}
	principal, _ := auth.FromContext(r.Context())
	_ = s.store.RecordAuditEvent(ctx, orgID, principal.ID, "github.sync", "", map[string]any{
		"installations": len(installations),
		"repositories":  repoCount,
		"warnings":      len(warnings),
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"installations": len(installations),
		"repositories":  repoCount,
		"warnings":      warnings,
	})
}

func (s *Server) enqueueRepositoryScan(w http.ResponseWriter, r *http.Request) {
	if s.github == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "GitHub App is not configured"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	repoID := r.PathValue("id")
	principal, _ := auth.FromContext(r.Context())
	if !principal.CanRepo(repoID) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "repository not found"})
		return
	}
	target, err := s.store.GetRepositoryTarget(ctx, repoID)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "repository not found"})
		return
	}
	if target.Archived {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "repository is archived"})
		return
	}
	const maxHistoryDepth = 5000
	mode := ""
	historyDepth := 0
	if r.Body != nil {
		var body struct {
			Mode         string `json:"mode"`
			HistoryDepth int    `json:"history_depth"`
		}
		if decodeErr := json.NewDecoder(io.LimitReader(r.Body, 32*1024)).Decode(&body); decodeErr != nil && !errors.Is(decodeErr, io.EOF) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid scan request"})
			return
		}
		historyDepth = body.HistoryDepth
		if historyDepth < 0 || historyDepth > maxHistoryDepth {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "history_depth must be between 0 and 5000"})
			return
		}
		if strings.TrimSpace(body.Mode) != "" {
			if strings.TrimSpace(body.Mode) != "in_depth" {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unsupported scan mode; use in_depth"})
				return
			}
			mode = "in_depth"
		}
	}
	payload, err := json.Marshal(jobs.ScanRepository{
		OrganizationID: target.OrganizationID,
		RepositoryID:   target.ID,
		InstallationID: target.InstallationID,
		Owner:          target.Owner,
		Repo:           target.Name,
		Ref:            target.DefaultBranch,
		Mode:           mode,
		HistoryDepth:   historyDepth,
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "job payload failed"})
		return
	}
	modeLabel := "standard"
	if mode == "in_depth" {
		modeLabel = "in_depth"
	}
	dedupe := fmt.Sprintf("repo-scan:%s:%s:%s", target.ID, target.DefaultBranch, modeLabel)
	if historyDepth > 0 {
		dedupe = fmt.Sprintf("repo-scan:%s:%s:%s:history:%d", target.ID, target.DefaultBranch, modeLabel, historyDepth)
	}
	jobID, err := s.store.EnqueueJob(ctx, "scan.repository", payload, dedupe)
	if err != nil {
		s.log.Error("enqueue repository scan failed", "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "enqueue failed"})
		return
	}
	status := "enqueued"
	if jobID == "" {
		status = "already_queued"
	}
	_ = s.store.RecordAuditEvent(ctx, target.OrganizationID, principal.ID, "repository.scan_requested", target.ID, map[string]any{
		"ref":    target.DefaultBranch,
		"status": status,
	})
	writeJSON(w, http.StatusAccepted, map[string]any{"job_id": jobID, "status": status})
}

func (s *Server) ecosystems(w http.ResponseWriter, r *http.Request) {
	registry := ecosystem.DefaultRegistry()
	writeJSON(w, http.StatusOK, map[string]any{
		"adapters": registry.Adapters,
		"summary":  registry.Summary(),
		"levels": []map[string]any{
			{"level": 0, "name": "Planned"},
			{"level": 1, "name": "Discovery"},
			{"level": 2, "name": "Intelligence"},
			{"level": 3, "name": "Planning"},
			{"level": 4, "name": "Remediation"},
			{"level": 5, "name": "Verified remediation"},
		},
	})
}

func (s *Server) repositoryProfile(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	repoID := r.PathValue("id")
	detail, err := s.store.GetRepository(ctx, repoID)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "repository not found"})
		return
	}
	principal, _ := auth.FromContext(r.Context())
	if !principal.CanRepo(detail.ID) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "repository not found"})
		return
	}
	profile, err := s.store.LatestRepositoryProfile(ctx, repoID)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "no repository profile yet; run a repository scan"})
		return
	}
	writeJSON(w, http.StatusOK, profile)
}

func (s *Server) repositoryGraph(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	repoID := r.PathValue("id")
	detail, err := s.store.GetRepository(ctx, repoID)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "repository not found"})
		return
	}
	principal, _ := auth.FromContext(r.Context())
	if !principal.CanRepo(detail.ID) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "repository not found"})
		return
	}
	graph, err := s.store.LatestRepositoryGraph(ctx, repoID)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "no repository graph yet; run a repository scan"})
		return
	}
	findings, err := s.store.ListRepositoryGraphFindings(ctx, repoID)
	if err != nil {
		s.log.Error("list repository graph findings failed", "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "findings unavailable"})
		return
	}
	writeJSON(w, http.StatusOK, struct {
		store.RepositoryGraph
		Findings []store.Finding `json:"findings"`
	}{RepositoryGraph: graph, Findings: findings})
}

func (s *Server) enqueueRepositoryGraph(w http.ResponseWriter, r *http.Request) {
	if s.github == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "GitHub App is not configured"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	repoID := r.PathValue("id")
	principal, _ := auth.FromContext(r.Context())
	if !principal.CanRepo(repoID) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "repository not found"})
		return
	}
	target, err := s.store.GetRepositoryTarget(ctx, repoID)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "repository not found"})
		return
	}
	payload, err := json.Marshal(jobs.ScanRepository{
		OrganizationID: target.OrganizationID,
		RepositoryID:   target.ID,
		InstallationID: target.InstallationID,
		Owner:          target.Owner,
		Repo:           target.Name,
		Ref:            target.DefaultBranch,
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "job payload failed"})
		return
	}
	dedupe := fmt.Sprintf("repo-graph:%s:%s", target.ID, target.DefaultBranch)
	jobID, err := s.store.EnqueueJob(ctx, "graph.repository", payload, dedupe)
	if err != nil {
		s.log.Error("enqueue repository graph failed", "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "enqueue failed"})
		return
	}
	status := "enqueued"
	if jobID == "" {
		status = "already_queued"
	}
	_ = s.store.RecordAuditEvent(ctx, target.OrganizationID, principal.ID, "repository.graph_requested", target.ID, map[string]any{
		"ref":    target.DefaultBranch,
		"status": status,
	})
	writeJSON(w, http.StatusAccepted, map[string]any{"job_id": jobID, "status": status})
}

func (s *Server) repositoryDetail(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	detail, err := s.store.GetRepository(ctx, r.PathValue("id"))
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "repository not found"})
		return
	}
	principal, _ := auth.FromContext(r.Context())
	if !principal.CanRepo(detail.ID) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "repository not found"})
		return
	}
	writeJSON(w, http.StatusOK, detail)
}

func (s *Server) repositorySettings(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	repoID := r.PathValue("id")
	detail, err := s.store.GetRepository(ctx, repoID)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "repository not found"})
		return
	}
	principal, _ := auth.FromContext(r.Context())
	if !principal.CanRepo(detail.ID) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "repository not found"})
		return
	}
	settings, err := s.store.GetRepositorySettings(ctx, repoID)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "settings unavailable"})
		return
	}
	writeJSON(w, http.StatusOK, settings)
}

func (s *Server) updateRepositorySettings(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Enforcement       bool     `json:"enforcement"`
		SeverityThreshold string   `json:"severity_threshold"`
		DeniedLicenses    []string `json:"denied_licenses"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid settings"})
		return
	}
	switch body.SeverityThreshold {
	case "critical", "high", "medium", "low":
	default:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "severity_threshold must be critical, high, medium, or low"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	repoID := r.PathValue("id")
	detail, err := s.store.GetRepository(ctx, repoID)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "repository not found"})
		return
	}
	principal, _ := auth.FromContext(r.Context())
	if !principal.CanRepo(detail.ID) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "repository not found"})
		return
	}
	settings := store.RepositorySettings{
		RepositoryID:      repoID,
		Enforcement:       body.Enforcement,
		SeverityThreshold: body.SeverityThreshold,
		DeniedLicenses:    body.DeniedLicenses,
	}
	if err := s.store.UpsertRepositorySettings(ctx, settings); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "settings update failed"})
		return
	}
	orgID, _ := s.store.DefaultOrganizationID(ctx)
	_ = s.store.RecordAuditEvent(ctx, orgID, principal.ID, "repository.settings", repoID, map[string]any{
		"enforcement":        body.Enforcement,
		"severity_threshold": body.SeverityThreshold,
		"denied_licenses":    body.DeniedLicenses,
	})
	updated, _ := s.store.GetRepositorySettings(ctx, repoID)
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) bulkUpdateFindings(w http.ResponseWriter, r *http.Request) {
	var body struct {
		IDs       []string   `json:"ids"`
		Status    string     `json:"status"`
		Reason    string     `json:"reason"`
		ExpiresAt *time.Time `json:"expires_at"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 128*1024)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid bulk update"})
		return
	}
	if len(body.IDs) == 0 || len(body.IDs) > 100 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "select between 1 and 100 findings"})
		return
	}
	allowed := map[string]bool{
		"open": true, "in_review": true, "confirmed": true,
		"false_positive": true, "risk_accepted": true, "suppressed": true,
		"remediated": true, "reopened": true,
	}
	if !allowed[body.Status] {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid finding status"})
		return
	}
	if (body.Status == "risk_accepted" || body.Status == "suppressed") && (strings.TrimSpace(body.Reason) == "" || body.ExpiresAt == nil || !body.ExpiresAt.After(time.Now())) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "risk acceptance and suppression require a reason and a future expiry"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	principal, _ := auth.FromContext(r.Context())
	updated := 0
	failed := 0
	for _, id := range body.IDs {
		detail, err := s.store.GetFindingDetail(ctx, id)
		if err != nil || !principal.CanRepo(detail.RepositoryID) {
			failed++
			continue
		}
		if _, err := s.store.UpdateFindingStatus(ctx, id, body.Status, body.Reason, principal.ID, body.ExpiresAt); err != nil {
			failed++
			continue
		}
		updated++
	}
	writeJSON(w, http.StatusOK, map[string]any{"updated": updated, "failed": failed})
}

func (s *Server) findings(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	if _, err := s.store.ExpireRiskAcceptances(ctx); err != nil {
		s.log.Warn("expire risk acceptances failed", "error", err)
	}
	limit, offset := pageParams(r, 100)
	out, total, err := s.store.ListFindings(ctx, store.FindingQuery{
		Limit:               limit,
		Offset:              offset,
		AllowedRepositories: principalRepositories(r),
		RepositoryID:        strings.TrimSpace(r.URL.Query().Get("repository_id")),
		Engine:              strings.TrimSpace(r.URL.Query().Get("engine")),
		Severity:            strings.TrimSpace(r.URL.Query().Get("severity")),
		Status:              strings.TrimSpace(r.URL.Query().Get("status")),
		Search:              strings.TrimSpace(r.URL.Query().Get("q")),
	})
	if err != nil {
		s.log.Error("list findings failed", "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "findings unavailable"})
		return
	}
	if out == nil {
		out = []store.Finding{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"findings": out,
		"pagination": map[string]any{
			"limit":  limit,
			"offset": offset,
			"total":  total,
		},
	})
}

func (s *Server) findingDetail(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	if _, err := s.store.ExpireRiskAcceptances(ctx); err != nil {
		s.log.Warn("expire risk acceptances failed", "error", err)
	}
	detail, err := s.store.GetFindingDetail(ctx, r.PathValue("id"))
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "finding not found"})
		return
	}
	principal, _ := auth.FromContext(r.Context())
	if !principal.CanRepo(detail.RepositoryID) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "finding not found"})
		return
	}
	writeJSON(w, http.StatusOK, detail)
}

func (s *Server) updateFinding(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Status         string     `json:"status"`
		Severity       string     `json:"severity"`
		SeverityReason string     `json:"severity_reason"`
		Reason         string     `json:"reason"`
		ExpiresAt      *time.Time `json:"expires_at"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid finding update"})
		return
	}
	if body.Status == "" && body.Severity == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "provide a status or severity change"})
		return
	}
	allowed := map[string]bool{
		"open": true, "in_review": true, "confirmed": true,
		"false_positive": true, "risk_accepted": true, "suppressed": true,
		"remediated": true, "reopened": true,
	}
	if body.Status != "" && !allowed[body.Status] {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid finding status"})
		return
	}
	if (body.Status == "risk_accepted" || body.Status == "suppressed") && (strings.TrimSpace(body.Reason) == "" || body.ExpiresAt == nil || !body.ExpiresAt.After(time.Now())) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "risk acceptance and suppression require a reason and a future expiry"})
		return
	}
	allowedSeverity := map[string]bool{
		"critical": true, "high": true, "medium": true, "low": true,
		"informational": true, "unknown": true, "detected": true,
	}
	if body.Severity != "" && !allowedSeverity[body.Severity] {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid finding severity"})
		return
	}
	if body.Severity != "" && body.Severity != "detected" && strings.TrimSpace(body.SeverityReason) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "a reason is required to adjust severity"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	detail, err := s.store.GetFindingDetail(ctx, r.PathValue("id"))
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "finding not found"})
		return
	}
	principal, _ := auth.FromContext(r.Context())
	if !principal.CanRepo(detail.RepositoryID) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "finding not found"})
		return
	}
	updated := detail
	if body.Severity != "" {
		updated, err = s.store.UpdateFindingSeverity(ctx, detail.ID, body.Severity, body.SeverityReason, principal.ID)
		if err != nil {
			s.log.Error("update finding severity failed", "error", err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "finding severity update failed"})
			return
		}
	}
	if body.Status != "" {
		updated, err = s.store.UpdateFindingStatus(ctx, detail.ID, body.Status, body.Reason, principal.ID, body.ExpiresAt)
		if err != nil {
			s.log.Error("update finding failed", "error", err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "finding update failed"})
			return
		}
	}
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) auditEvents(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	limit, offset := pageParams(r, 100)
	out, err := s.store.ListAuditEvents(ctx, limit+offset)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "audit events unavailable"})
		return
	}
	out = pageSlice(out, offset, limit)
	if out == nil {
		out = []store.AuditEvent{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": out})
}

func (s *Server) exportAuditEvents(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	events, err := s.store.ListAuditEvents(ctx, 5000)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "audit events unavailable"})
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="purplepanther-audit.csv"`)
	writer := csv.NewWriter(w)
	_ = writer.Write([]string{"id", "created_at", "actor", "action", "target", "metadata"})
	for _, event := range events {
		metadata, _ := json.Marshal(event.Metadata)
		_ = writer.Write([]string{event.ID, event.CreatedAt.Format(time.RFC3339), event.Actor, event.Action, event.Target, string(metadata)})
	}
	writer.Flush()
}

func (s *Server) runRetention(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	stats, err := s.store.RunRetention(ctx, s.cfg.RetentionDays, s.cfg.AuditRetentionDays)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "retention failed"})
		return
	}
	principal, _ := auth.FromContext(r.Context())
	orgID, _ := s.store.DefaultOrganizationID(ctx)
	_ = s.store.RecordAuditEvent(ctx, orgID, principal.ID, "maintenance.retention", "", map[string]any{"stats": stats})
	writeJSON(w, http.StatusOK, stats)
}

func (s *Server) settings(w http.ResponseWriter, r *http.Request) {
	principal, _ := auth.FromContext(r.Context())
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	aiConfigured := s.cfg.AIEnabled()
	aiSource := "none"
	aiModel := ""
	aiProvider := ""
	if aiConfigured {
		aiSource = "environment"
		aiModel = s.cfg.AIModel
		aiProvider = aisast.NormalizeProvider(s.cfg.AIProvider)
	}
	blockPolicy := store.BlockingPolicy{BlockSeverity: "off"}
	if s.store != nil {
		if orgID, err := s.store.DefaultOrganizationID(ctx); err == nil {
			if policy, policyErr := s.store.GetBlockingPolicy(ctx, orgID); policyErr == nil {
				blockPolicy = policy
			} else {
				s.log.Warn("load blocking policy failed", "error", policyErr)
			}
			if modelSettings, err := s.store.GetModelSettings(ctx, orgID); err == nil && modelSettings.Enabled && modelSettings.BaseURL != "" && modelSettings.Model != "" {
				aiConfigured = true
				aiSource = "organization"
				aiModel = modelSettings.Model
				aiProvider = aisast.NormalizeProvider(modelSettings.Provider)
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"auth_mode":                principal.AuthType,
		"role":                     principal.Role,
		"oidc_configured":          false,
		"github_configured":        s.github != nil,
		"enforcement":              s.cfg.Enforce,
		"block_severity":           blockPolicy.BlockSeverity,
		"block_ai_sast":            blockPolicy.BlockAiSast,
		"ai_configured":            aiConfigured,
		"ai_source":                aiSource,
		"ai_model":                 aiModel,
		"ai_provider":              aiProvider,
		"notifications_configured": s.cfg.NotifyWebhookURL != "" || s.cfg.NotifySlackURL != "" || s.cfg.SMTPHost != "",
		"check_name":               s.cfg.GitHubCheckName,
		"ai_check_name":            s.cfg.GitHubAICheckName,
		"history_scan_depth":       s.cfg.HistoryScanDepth,
	})
}

func (s *Server) reviewGuidance(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	orgID, err := s.store.DefaultOrganizationID(ctx)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "organization unavailable"})
		return
	}
	repoID := strings.TrimSpace(r.URL.Query().Get("repository_id"))
	principal, _ := auth.FromContext(r.Context())
	if repoID != "" {
		if _, err := s.store.GetRepository(ctx, repoID); err != nil {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "repository not found"})
			return
		}
		if !principal.CanRepo(repoID) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "repository not found"})
			return
		}
	}
	org, repo, effective, err := s.loadReviewGuidance(ctx, orgID, repoID)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "review guidance unavailable"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"organization": org,
		"repository":   repo,
		"effective":    effective,
	})
}

func (s *Server) updateReviewGuidance(w http.ResponseWriter, r *http.Request) {
	var body struct {
		RepositoryID       string   `json:"repository_id"`
		ReviewFocus        string   `json:"review_focus"`
		ReviewInstructions string   `json:"review_instructions"`
		IgnoreInstructions string   `json:"ignore_instructions"`
		IgnoredPaths       []string `json:"ignored_paths"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 128*1024)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid review guidance"})
		return
	}
	repoID := strings.TrimSpace(body.RepositoryID)
	principal, _ := auth.FromContext(r.Context())
	if repoID == "" && principal.Role != auth.RoleAdmin {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "only administrators can change organization guidance"})
		return
	}
	if repoID != "" && !principal.CanRepo(repoID) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "repository not found"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	orgID, err := s.store.DefaultOrganizationID(ctx)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "organization unavailable"})
		return
	}
	if repoID != "" {
		if _, err := s.store.GetRepository(ctx, repoID); err != nil {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "repository not found"})
			return
		}
	}
	rawFocus := strings.TrimSpace(body.ReviewFocus)
	focus := store.NormalizeReviewFocus(rawFocus)
	if rawFocus != "" && focus == "" && !(repoID != "" && strings.EqualFold(rawFocus, "inherit")) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid review focus"})
		return
	}
	if repoID == "" && focus == "" {
		focus = store.ReviewFocusSecurity
	}
	if len(body.ReviewInstructions) > 12000 || len(body.IgnoreInstructions) > 12000 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "review instructions are limited to 12000 characters each"})
		return
	}
	if len(body.IgnoredPaths) > 100 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "at most 100 ignored path patterns are allowed"})
		return
	}
	for _, pattern := range body.IgnoredPaths {
		if len(strings.TrimSpace(pattern)) > 200 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "ignored path patterns are limited to 200 characters"})
			return
		}
	}
	paths := store.NormalizeIgnoredPaths(body.IgnoredPaths)
	if err := s.store.UpsertReviewGuidance(ctx, store.ReviewGuidance{
		OrganizationID:     orgID,
		RepositoryID:       repoID,
		ReviewFocus:        focus,
		ReviewInstructions: strings.TrimSpace(body.ReviewInstructions),
		IgnoreInstructions: strings.TrimSpace(body.IgnoreInstructions),
		IgnoredPaths:       paths,
		UpdatedBy:          principal.ID,
	}); err != nil {
		s.log.Error("save review guidance failed", "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "review guidance update failed"})
		return
	}
	scope := "organization"
	if repoID != "" {
		scope = "repository"
	}
	_ = s.store.RecordAuditEvent(ctx, orgID, principal.ID, "review_guidance.updated", repoID, map[string]any{
		"scope":                     scope,
		"review_focus":              focus,
		"review_instructions_chars": len(body.ReviewInstructions),
		"ignore_instructions_chars": len(body.IgnoreInstructions),
		"ignored_paths":             paths,
	})
	org, repo, effective, err := s.loadReviewGuidance(ctx, orgID, repoID)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "review guidance unavailable"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"organization": org,
		"repository":   repo,
		"effective":    effective,
	})
}

func (s *Server) loadReviewGuidance(ctx context.Context, orgID, repoID string) (store.ReviewGuidance, store.ReviewGuidance, store.ReviewGuidance, error) {
	org, err := s.store.GetReviewGuidance(ctx, orgID, "")
	if err != nil {
		return store.ReviewGuidance{}, store.ReviewGuidance{}, store.ReviewGuidance{}, err
	}
	repo := store.ReviewGuidance{OrganizationID: orgID, RepositoryID: repoID, IgnoredPaths: []string{}}
	if repoID != "" {
		repo, err = s.store.GetReviewGuidance(ctx, orgID, repoID)
		if err != nil {
			return store.ReviewGuidance{}, store.ReviewGuidance{}, store.ReviewGuidance{}, err
		}
	}
	effective := store.MergeReviewGuidance(org, repo)
	if org.IgnoredPaths == nil {
		org.IgnoredPaths = []string{}
	}
	if repo.IgnoredPaths == nil {
		repo.IgnoredPaths = []string{}
	}
	if effective.IgnoredPaths == nil {
		effective.IgnoredPaths = []string{}
	}
	return org, repo, effective, nil
}

func (s *Server) modelSettings(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	orgID, err := s.store.DefaultOrganizationID(ctx)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "organization unavailable"})
		return
	}
	settings, err := s.store.GetModelSettings(ctx, orgID)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "model settings unavailable"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"provider":      aisast.NormalizeProvider(settings.Provider),
		"enabled":       settings.Enabled,
		"base_url":      settings.BaseURL,
		"model":         settings.Model,
		"api_key_set":   settings.APIKeyCiphertext != "",
		"api_key_last4": settings.APIKeyLast4,
		"updated_by":    settings.UpdatedBy,
		"updated_at":    settings.UpdatedAt,
	})
}

func (s *Server) updateModelSettings(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Provider    string `json:"provider"`
		Enabled     bool   `json:"enabled"`
		BaseURL     string `json:"base_url"`
		Model       string `json:"model"`
		APIKey      string `json:"api_key"`
		ClearAPIKey bool   `json:"clear_api_key"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 32*1024)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid model settings"})
		return
	}
	provider := aisast.NormalizeProvider(body.Provider)
	if !aisast.ProviderValid(provider) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unsupported model provider"})
		return
	}
	baseURL := strings.TrimRight(strings.TrimSpace(body.BaseURL), "/")
	model := strings.TrimSpace(body.Model)
	apiKey := strings.TrimSpace(body.APIKey)
	if body.Enabled {
		if baseURL == "" || model == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "base URL and model are required when AI SAST is enabled"})
			return
		}
		parsed, err := url.Parse(baseURL)
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "base URL must be an http or https URL"})
			return
		}
	}
	if len(model) > 200 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "model name is too long"})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	orgID, err := s.store.DefaultOrganizationID(ctx)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "organization unavailable"})
		return
	}
	existing, err := s.store.GetModelSettings(ctx, orgID)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "model settings unavailable"})
		return
	}
	providerChanged := existing.Provider != "" && aisast.NormalizeProvider(existing.Provider) != provider
	credentialsChanged := providerChanged && providerCredentialFamily(existing.Provider) != providerCredentialFamily(provider)
	ciphertext := existing.APIKeyCiphertext
	last4 := existing.APIKeyLast4
	if credentialsChanged || body.ClearAPIKey {
		ciphertext = ""
		last4 = ""
	}
	if apiKey != "" {
		if s.box == nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "secret encryption is not configured"})
			return
		}
		ciphertext, err = s.box.Encrypt(apiKey)
		if err != nil {
			s.log.Error("encrypt model API key failed", "error", err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not store model API key"})
			return
		}
		last4 = keyLast4(apiKey)
	}
	if body.Enabled && aisast.ProviderRequiresKey(provider) && ciphertext == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "an API key is required for this provider"})
		return
	}
	principal, _ := auth.FromContext(r.Context())
	if err := s.store.UpsertModelSettings(ctx, store.ModelSettings{
		OrganizationID:   orgID,
		Provider:         provider,
		Enabled:          body.Enabled,
		BaseURL:          baseURL,
		Model:            model,
		APIKeyCiphertext: ciphertext,
		APIKeyLast4:      last4,
		UpdatedBy:        principal.ID,
	}); err != nil {
		s.log.Error("save model settings failed", "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "model settings update failed"})
		return
	}
	_ = s.store.RecordAuditEvent(ctx, orgID, principal.ID, "model.settings", "", map[string]any{
		"provider":        provider,
		"enabled":         body.Enabled,
		"base_url":        baseURL,
		"model":           model,
		"api_key_last4":   last4,
		"api_key_cleared": body.ClearAPIKey || credentialsChanged,
	})
	updated, _ := s.store.GetModelSettings(ctx, orgID)
	writeJSON(w, http.StatusOK, map[string]any{
		"provider":      aisast.NormalizeProvider(updated.Provider),
		"enabled":       updated.Enabled,
		"base_url":      updated.BaseURL,
		"model":         updated.Model,
		"api_key_set":   updated.APIKeyCiphertext != "",
		"api_key_last4": updated.APIKeyLast4,
		"updated_by":    updated.UpdatedBy,
		"updated_at":    updated.UpdatedAt,
	})
}

func (s *Server) listModelOptions(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Provider string `json:"provider"`
		BaseURL  string `json:"base_url"`
		APIKey   string `json:"api_key"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 32*1024)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid model list request"})
		return
	}
	provider := aisast.NormalizeProvider(body.Provider)
	if !aisast.ProviderValid(provider) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unsupported model provider"})
		return
	}
	baseURL := strings.TrimRight(strings.TrimSpace(body.BaseURL), "/")
	if baseURL == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "base URL is required"})
		return
	}
	parsed, err := url.Parse(baseURL)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "base URL must be an http or https URL"})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	apiKey := strings.TrimSpace(body.APIKey)
	if apiKey == "" && s.store != nil {
		if orgID, err := s.store.DefaultOrganizationID(ctx); err == nil {
			if existing, err := s.store.GetModelSettings(ctx, orgID); err == nil && providerCredentialFamily(existing.Provider) == providerCredentialFamily(provider) && existing.APIKeyCiphertext != "" {
				if s.box == nil {
					writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "secret encryption is not configured"})
					return
				}
				apiKey, err = s.box.Decrypt(existing.APIKeyCiphertext)
				if err != nil {
					writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not read the stored API key"})
					return
				}
			}
		}
	}
	if apiKey == "" && aisast.ProviderRequiresKey(provider) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "enter an API key to load models from this provider"})
		return
	}
	models, err := aisast.ListModels(ctx, provider, baseURL, apiKey, 15*time.Second)
	if err != nil {
		s.log.Warn("list provider models failed", "error", err, "provider", provider)
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"provider": provider,
		"protocol": aisast.ProviderProtocol(provider),
		"models":   models,
	})
}

func keyLast4(key string) string {
	if len(key) <= 4 {
		return ""
	}
	return key[len(key)-4:]
}

// providerCredentialFamily groups providers that use the same vendor API key.
// Switching between OpenCode Zen and OpenCode Go therefore keeps the stored
// key instead of forcing the operator to paste the same OpenCode key again.
func providerCredentialFamily(provider string) string {
	normalized := aisast.NormalizeProvider(provider)
	switch normalized {
	case aisast.ProviderOpenCode, aisast.ProviderOpenCodeGo:
		return aisast.ProviderOpenCode
	default:
		return normalized
	}
}

func (s *Server) aiRuns(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	limit, offset := pageParams(r, 100)
	out, err := s.store.ListAIRuns(ctx, limit+offset)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "AI runs unavailable"})
		return
	}
	out = pageSlice(out, offset, limit)
	if out == nil {
		out = []store.AIRun{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ai_runs": out})
}

func (s *Server) jobs(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	limit, offset := pageParams(r, 100)
	out, err := s.store.ListJobs(ctx, limit+offset)
	if err != nil {
		s.log.Error("list jobs failed", "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "jobs unavailable"})
		return
	}
	out = pageSlice(out, offset, limit)
	if out == nil {
		out = []store.Job{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"jobs": out})
}

func (s *Server) scanRuns(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	limit, offset := pageParams(r, 100)
	out, err := s.store.ListScanRuns(ctx, limit+offset, principalRepositories(r))
	if err != nil {
		s.log.Error("list scan runs failed", "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "scan runs unavailable"})
		return
	}
	out = pageSlice(out, offset, limit)
	if out == nil {
		out = []store.ScanRun{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"scan_runs": out})
}

func (s *Server) advisorySyncRuns(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	limit, _ := pageParams(r, 20)
	if limit > 100 {
		limit = 100
	}
	out, err := s.store.ListAdvisorySyncRuns(ctx, limit)
	if err != nil {
		s.log.Error("list advisory sync runs failed", "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "advisory sync runs unavailable"})
		return
	}
	if out == nil {
		out = []store.AdvisorySyncRun{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"advisory_sync_runs": out})
}

func (s *Server) dependencies(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	limit, offset := pageParams(r, 500)
	out, err := s.store.ListDependencies(ctx, limit+offset, principalRepositories(r))
	if err != nil {
		s.log.Error("list dependencies failed", "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "dependencies unavailable"})
		return
	}
	out = pageSlice(out, offset, limit)
	if out == nil {
		out = []store.DependencyRow{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"dependencies": out})
}

func (s *Server) sboms(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	limit, offset := pageParams(r, 100)
	out, err := s.store.ListSBOMs(ctx, limit+offset, principalRepositories(r))
	if err != nil {
		s.log.Error("list SBOMs failed", "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "SBOMs unavailable"})
		return
	}
	out = pageSlice(out, offset, limit)
	if out == nil {
		out = []store.SBOMRecord{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"sboms": out})
}

func (s *Server) downloadSBOM(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	id := r.PathValue("id")
	record, content, err := s.store.GetSBOM(ctx, id)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "SBOM not found"})
		return
	}
	if principal, ok := auth.FromContext(r.Context()); ok && !principal.CanRepo(record.RepositoryID) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "SBOM not found"})
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", "sbom-"+record.Format+"-"+id+".json"))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(content)
}

func (s *Server) licenses(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	limit, offset := pageParams(r, 200)
	out, err := s.store.ListLicenseFindings(ctx, limit+offset, principalRepositories(r))
	if err != nil {
		s.log.Error("list license findings failed", "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "license findings unavailable"})
		return
	}
	out = pageSlice(out, offset, limit)
	if out == nil {
		out = []store.LicenseRow{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"licenses": out})
}

func (s *Server) githubWebhook(w http.ResponseWriter, r *http.Request) {
	if s.github == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "GitHub App is not configured"})
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 10*1024*1024))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid body"})
		return
	}
	if !github.VerifySignature(s.cfg.GitHubWebhookSecret, body, r.Header.Get("X-Hub-Signature-256")) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid signature"})
		return
	}
	deliveryID := r.Header.Get("X-GitHub-Delivery")
	eventName := r.Header.Get("X-GitHub-Event")
	action := ""
	if deliveryID == "" || eventName == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing GitHub delivery headers"})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	process, err := s.store.BeginWebhookDelivery(ctx, deliveryID, eventName, action)
	if err != nil {
		s.log.Error("record webhook delivery failed", "error", err, "delivery", deliveryID)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "delivery storage failed"})
		return
	}
	if !process {
		writeJSON(w, http.StatusAccepted, map[string]string{"status": "duplicate"})
		return
	}

	mark := func(status, message string) {
		markCtx, markCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer markCancel()
		if err := s.store.MarkWebhookDelivery(markCtx, deliveryID, status, message); err != nil {
			s.log.Error("mark webhook delivery failed", "error", err, "delivery", deliveryID)
		}
	}

	if eventName == "push" {
		event, err := github.ParsePushEvent(body)
		if err != nil {
			mark("failed", err.Error())
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid push event"})
			return
		}
		if event.Deleted || event.After == strings.Repeat("0", 40) || event.Ref != "refs/heads/"+event.Repository.DefaultBranch {
			mark("ignored", "non-default or deleted push")
			writeJSON(w, http.StatusAccepted, map[string]string{"status": "ignored"})
			return
		}
		orgID, err := s.store.DefaultOrganizationID(ctx)
		if err != nil {
			mark("failed", err.Error())
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "organization unavailable"})
			return
		}
		installationID, err := s.store.UpsertInstallation(ctx, orgID, event.Installation.ID, event.Installation.Account.Login, event.Installation.Account.Type)
		if err != nil {
			mark("failed", err.Error())
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "installation storage failed"})
			return
		}
		owner := event.Repository.Owner.Login
		name := event.Repository.Name
		if owner == "" || name == "" {
			if parts := strings.SplitN(event.Repository.FullName, "/", 2); len(parts) == 2 {
				owner, name = parts[0], parts[1]
			}
		}
		repositoryID, err := s.store.UpsertRepository(ctx, orgID, installationID, event.Repository.ID, owner, name, event.Repository.FullName, event.Repository.DefaultBranch, event.Repository.Private, event.Repository.Archived)
		if err != nil {
			mark("failed", err.Error())
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "repository storage failed"})
			return
		}
		payload, err := json.Marshal(jobs.ScanRepository{
			OrganizationID: orgID,
			RepositoryID:   repositoryID,
			InstallationID: event.Installation.ID,
			Owner:          owner,
			Repo:           name,
			Ref:            event.Repository.DefaultBranch,
			CommitSHA:      event.After,
		})
		if err != nil {
			mark("failed", err.Error())
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "job payload failed"})
			return
		}
		dedupe := fmt.Sprintf("repo-scan:%s:%s", repositoryID, event.After)
		jobID, err := s.store.EnqueueJob(ctx, "scan.repository", payload, dedupe)
		if err != nil {
			mark("failed", err.Error())
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "enqueue failed"})
			return
		}
		graphDedupe := fmt.Sprintf("repo-graph:%s:%s", repositoryID, event.After)
		if _, graphErr := s.store.EnqueueJob(ctx, "graph.repository", payload, graphDedupe); graphErr != nil {
			s.log.Error("enqueue repository graph on push failed", "error", graphErr)
		}
		mark("enqueued", "")
		writeJSON(w, http.StatusAccepted, map[string]string{"status": "enqueued", "job_id": jobID})
		return
	}
	if eventName == "installation" {
		event, err := github.ParseInstallationEvent(body)
		if err != nil {
			mark("failed", err.Error())
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid installation event"})
			return
		}
		switch event.Action {
		case "suspend", "deleted":
			if err := s.store.SetInstallationSuspended(ctx, event.Installation.ID, true); err != nil {
				mark("failed", err.Error())
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "installation update failed"})
				return
			}
			mark("processed", "")
		case "unsuspend":
			if err := s.store.SetInstallationSuspended(ctx, event.Installation.ID, false); err != nil {
				mark("failed", err.Error())
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "installation update failed"})
				return
			}
			mark("processed", "")
		case "created":
			orgID, err := s.store.DefaultOrganizationID(ctx)
			if err != nil {
				mark("failed", err.Error())
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "organization unavailable"})
				return
			}
			if _, err := s.store.UpsertInstallation(ctx, orgID, event.Installation.ID, event.Installation.Account.Login, event.Installation.Account.Type); err != nil {
				mark("failed", err.Error())
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "installation storage failed"})
				return
			}
			mark("processed", "")
		default:
			mark("ignored", "unsupported installation action")
			writeJSON(w, http.StatusAccepted, map[string]string{"status": "ignored"})
			return
		}
		writeJSON(w, http.StatusAccepted, map[string]string{"status": "processed"})
		return
	}
	if eventName != "pull_request" {
		mark("ignored", "unsupported event")
		writeJSON(w, http.StatusAccepted, map[string]string{"status": "ignored"})
		return
	}
	event, err := github.ParsePullRequestEvent(body)
	if err != nil {
		mark("failed", err.Error())
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid pull_request event"})
		return
	}
	if event.Action == "closed" {
		state := "closed"
		if event.PullRequest.Merged {
			state = "merged"
		}
		if err := s.store.UpdatePullRequestReviewState(ctx, event.Repository.ID, event.Number, state); err != nil {
			mark("failed", err.Error())
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "pull request state update failed"})
			return
		}
		mark("processed", "")
		writeJSON(w, http.StatusAccepted, map[string]string{"status": "processed"})
		return
	}
	if !github.IsScannableAction(event.Action) {
		mark("ignored", "unsupported pull_request action")
		writeJSON(w, http.StatusAccepted, map[string]string{"status": "ignored"})
		return
	}

	orgID, err := s.store.DefaultOrganizationID(ctx)
	if err != nil {
		mark("failed", err.Error())
		s.log.Error("default organization unavailable", "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "organization unavailable"})
		return
	}
	installationID, err := s.store.UpsertInstallation(ctx, orgID, event.Installation.ID, event.Installation.Account.Login, event.Installation.Account.Type)
	if err != nil {
		mark("failed", err.Error())
		s.log.Error("upsert installation failed", "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "installation storage failed"})
		return
	}
	owner := event.Repository.Owner.Login
	name := event.Repository.Name
	if owner == "" || name == "" {
		parts := strings.SplitN(event.Repository.FullName, "/", 2)
		if len(parts) == 2 {
			owner, name = parts[0], parts[1]
		}
	}
	repositoryID, err := s.store.UpsertRepository(ctx, orgID, installationID, event.Repository.ID, owner, name, event.Repository.FullName, event.Repository.DefaultBranch, event.Repository.Private, event.Repository.Archived)
	if err != nil {
		mark("failed", err.Error())
		s.log.Error("upsert repository failed", "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "repository storage failed"})
		return
	}

	headRepoOwner, headRepoName, headRepoFull := owner, name, event.Repository.FullName
	if event.PullRequest.Head.Repo != nil {
		if headRepoFullName := strings.TrimSpace(event.PullRequest.Head.Repo.FullName); headRepoFullName != "" {
			headRepoFull = headRepoFullName
			if parts := strings.SplitN(headRepoFullName, "/", 2); len(parts) == 2 {
				headRepoOwner, headRepoName = parts[0], parts[1]
			}
		} else {
			if login := strings.TrimSpace(event.PullRequest.Head.Repo.Owner.Login); login != "" {
				headRepoOwner = login
			}
			if repoName := strings.TrimSpace(event.PullRequest.Head.Repo.Name); repoName != "" {
				headRepoName = repoName
			}
			if headRepoOwner != "" && headRepoName != "" {
				headRepoFull = headRepoOwner + "/" + headRepoName
			}
		}
	}
	payload, err := json.Marshal(jobs.ScanPullRequest{
		OrganizationID: orgID,
		RepositoryID:   repositoryID,
		InstallationID: event.Installation.ID,
		Owner:          owner,
		Repo:           name,
		Number:         event.Number,
		HeadSHA:        event.PullRequest.Head.SHA,
		BaseSHA:        event.PullRequest.Base.SHA,
		HeadRef:        event.PullRequest.Head.Ref,
		BaseRef:        event.PullRequest.Base.Ref,
		HeadRepoOwner:  headRepoOwner,
		HeadRepoName:   headRepoName,
		HeadRepoFull:   headRepoFull,
		Title:          event.PullRequest.Title,
		HTMLURL:        event.PullRequest.HTMLURL,
		Author:         event.PullRequest.User.Login,
		State:          event.PullRequest.State,
		Draft:          event.PullRequest.Draft,
		Action:         event.Action,
	})
	if err != nil {
		mark("failed", err.Error())
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "job payload failed"})
		return
	}
	dedupe := fmt.Sprintf("pr:%s:%d:%s:security", event.Repository.FullName, event.Number, event.PullRequest.Head.SHA)
	jobID, err := s.store.EnqueueJob(ctx, "scan.pull_request", payload, dedupe)
	if err != nil {
		mark("failed", err.Error())
		s.log.Error("enqueue pull request scan failed", "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "enqueue failed"})
		return
	}
	mark("enqueued", "")
	writeJSON(w, http.StatusAccepted, map[string]string{"status": "enqueued", "job_id": jobID})
}

func (s *Server) enqueueNoop(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	id, err := s.store.EnqueueJob(ctx, "noop", []byte(`{"source":"api"}`), "")
	if err != nil {
		s.log.Error("enqueue noop failed", "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "enqueue failed"})
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]string{"job_id": id})
}

func (s *Server) enqueueDemoScan(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	orgID, err := s.store.DefaultOrganizationID(ctx)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "default organization unavailable"})
		return
	}
	installationID, err := s.store.UpsertInstallation(ctx, orgID, 1, "demo", "Organization")
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "demo installation failed"})
		return
	}
	repositoryID, err := s.store.UpsertRepository(ctx, orgID, installationID, 1, "demo", "purplepanther", "demo/purplepanther", "main", false, false)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "demo repository failed"})
		return
	}
	payload, _ := json.Marshal(jobs.ScanDemo{
		OrganizationID: orgID,
		RepositoryID:   repositoryID,
		Path:           "/demo/repo",
		Revision:       "demo",
	})
	id, err := s.store.EnqueueJob(ctx, "scan.demo", payload, "")
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "demo scan enqueue failed"})
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]string{"job_id": id, "status": "enqueued"})
}

func (s *Server) static() http.Handler {
	root, err := filepath.Abs(s.cfg.WebDir)
	if err != nil {
		root = s.cfg.WebDir
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
			return
		}
		clean := path.Clean("/" + r.URL.Path)
		rel := strings.TrimPrefix(clean, "/")
		file := filepath.Join(root, filepath.FromSlash(rel))
		if !within(root, file) {
			http.NotFound(w, r)
			return
		}
		if info, err := os.Stat(file); err == nil && !info.IsDir() {
			http.ServeFile(w, r, file)
			return
		}
		index := filepath.Join(root, "index.html")
		if _, err := os.Stat(index); err == nil {
			http.ServeFile(w, r, index)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, `<!doctype html><html><body><h1>PurplePanther</h1><p>The console has not been built. Run <code>cd web && npm install && npm run build</code>.</p></body></html>`)
	})
}

func (s *Server) withCORS(next http.Handler) http.Handler {
	origin := s.cfg.DevCORS
	if origin == "" {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Origin") == origin {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Vary", "Origin")
			w.Header().Set("Access-Control-Allow-Credentials", "true")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		}
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) withLogging(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		s.log.Info("http request",
			"method", r.Method,
			"path", r.URL.Path,
			"status", rec.status,
			"duration_ms", time.Since(start).Milliseconds(),
		)
	})
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(status int) {
	r.status = status
	r.ResponseWriter.WriteHeader(status)
}

func principalRepositories(r *http.Request) []string {
	principal, ok := auth.FromContext(r.Context())
	if !ok {
		return []string{}
	}
	return principal.Repositories
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func pageParams(r *http.Request, fallback int) (int, int) {
	limit := queryLimit(r, fallback)
	offset := 0
	if raw := r.URL.Query().Get("offset"); raw != "" {
		if value, err := strconv.Atoi(raw); err == nil && value > 0 {
			offset = value
			if offset > 10000 {
				offset = 10000
			}
		}
	}
	return limit, offset
}

func pageSlice[T any](items []T, offset, limit int) []T {
	if offset >= len(items) {
		return []T{}
	}
	end := offset + limit
	if end > len(items) {
		end = len(items)
	}
	return items[offset:end]
}

func queryLimit(r *http.Request, fallback int) int {
	raw := r.URL.Query().Get("limit")
	if raw == "" {
		return fallback
	}
	value, err := strconv.Atoi(raw)
	if err != nil || value <= 0 {
		return fallback
	}
	if value > 500 {
		return 500
	}
	return value
}

func within(root, file string) bool {
	rel, err := filepath.Rel(root, file)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}
