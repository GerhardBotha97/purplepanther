package api

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/purplepanther/purplepanther/internal/auth"
	"github.com/purplepanther/purplepanther/internal/verify"
)

func (s *Server) repositoryVerification(w http.ResponseWriter, r *http.Request) {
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
	cfg, err := s.store.GetVerificationConfig(ctx, repoID)
	if err != nil {
		s.log.Error("get verification config failed", "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "verification settings unavailable"})
		return
	}
	writeJSON(w, http.StatusOK, cfg)
}

func (s *Server) repositoryVerificationRuns(w http.ResponseWriter, r *http.Request) {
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
	limit, _ := pageParams(r, 50)
	if limit > 200 {
		limit = 200
	}
	runs, err := s.store.ListVerificationRuns(ctx, repoID, strings.TrimSpace(r.URL.Query().Get("scan_run_id")), limit)
	if err != nil {
		s.log.Error("list verification runs failed", "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "verification runs unavailable"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"verification_runs": runs})
}

func (s *Server) updateRepositoryVerification(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Enabled  bool             `json:"enabled"`
		Projects []verify.Project `json:"projects"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 128*1024)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid verification settings"})
		return
	}
	projects := body.Projects
	if len(projects) > 0 {
		normalized, err := verify.NormalizeAndValidateProjects(projects)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		projects = normalized
	} else if body.Enabled {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "add at least one verification project before enabling the runner"})
		return
	}
	if projects == nil {
		projects = []verify.Project{}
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
	cfg := verify.Config{
		RepositoryID: repoID,
		Enabled:      body.Enabled,
		Projects:     projects,
		UpdatedBy:    principal.ID,
	}
	if err := s.store.UpsertVerificationConfig(ctx, cfg); err != nil {
		s.log.Error("update verification config failed", "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "verification settings update failed"})
		return
	}
	orgID, _ := s.store.DefaultOrganizationID(ctx)
	_ = s.store.RecordAuditEvent(ctx, orgID, principal.ID, "repository.verification", repoID, map[string]any{
		"enabled":  body.Enabled,
		"projects": len(projects),
	})
	updated, err := s.store.GetVerificationConfig(ctx, repoID)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "verification settings unavailable"})
		return
	}
	writeJSON(w, http.StatusOK, updated)
}
