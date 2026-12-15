package api

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/purplepanther/purplepanther/internal/store"
)

func (s *Server) pullRequests(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	limit, offset := pageParams(r, 100)
	state := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("state")))
	if state == "" {
		state = "open"
	}
	switch state {
	case "open", "closed", "merged", "all":
	default:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "state must be open, closed, merged, or all"})
		return
	}
	out, total, err := s.store.ListPullRequestReviews(ctx, limit, offset, state, principalRepositories(r), strings.TrimSpace(r.URL.Query().Get("repository_id")))
	if err != nil {
		s.log.Error("list pull requests failed", "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "pull requests unavailable"})
		return
	}
	if out == nil {
		out = []store.PullRequestReview{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"pull_requests": out,
		"pagination": map[string]any{
			"limit":  limit,
			"offset": offset,
			"total":  total,
		},
	})
}
