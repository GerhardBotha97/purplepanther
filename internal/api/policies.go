package api

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/purplepanther/purplepanther/internal/auth"
	"github.com/purplepanther/purplepanther/internal/store"
)

func validBlockSeverity(value string) bool {
	switch value {
	case "off", "critical", "high", "medium", "low":
		return true
	default:
		return false
	}
}

func (s *Server) updateBlockingPolicy(w http.ResponseWriter, r *http.Request) {
	var body struct {
		BlockSeverity string `json:"block_severity"`
		BlockAiSast   bool   `json:"block_ai_sast"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 32*1024)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid blocking policy"})
		return
	}
	severity := strings.ToLower(strings.TrimSpace(body.BlockSeverity))
	if severity == "" {
		severity = "off"
	}
	if !validBlockSeverity(severity) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "block_severity must be off, critical, high, medium, or low"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	orgID, err := s.store.DefaultOrganizationID(ctx)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "organization unavailable"})
		return
	}
	principal, _ := auth.FromContext(r.Context())
	policy := store.BlockingPolicy{
		OrganizationID: orgID,
		BlockSeverity:  severity,
		BlockAiSast:    body.BlockAiSast,
		UpdatedBy:      principal.ID,
	}
	if err := s.store.UpsertBlockingPolicy(ctx, policy); err != nil {
		s.log.Error("update blocking policy failed", "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "blocking policy update failed"})
		return
	}
	_ = s.store.RecordAuditEvent(ctx, orgID, principal.ID, "policy.pr_blocking", "", map[string]any{
		"block_severity": severity,
		"block_ai_sast":  body.BlockAiSast,
	})
	updated, err := s.store.GetBlockingPolicy(ctx, orgID)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "blocking policy unavailable"})
		return
	}
	writeJSON(w, http.StatusOK, updated)
}
