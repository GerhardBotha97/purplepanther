package store

import (
	"context"
	"fmt"
	"time"
)

// RetentionStats reports deleted rows by category.
type RetentionStats struct {
	ScanRuns          int64 `json:"scan_runs"`
	Jobs              int64 `json:"jobs"`
	AuditEvents       int64 `json:"audit_events"`
	WebhookDeliveries int64 `json:"webhook_deliveries"`
	UserSessions      int64 `json:"user_sessions"`
	RepositoryGraphs  int64 `json:"repository_graphs"`
}

// RunRetention deletes expired operational data. Findings remain; scan
// occurrences and artifacts cascade from the scan run.
func (s *Store) RunRetention(ctx context.Context, retentionDays, auditRetentionDays int) (RetentionStats, error) {
	if retentionDays <= 0 {
		retentionDays = 90
	}
	if auditRetentionDays <= 0 {
		auditRetentionDays = 365
	}
	scanCutoff := time.Now().AddDate(0, 0, -retentionDays)
	auditCutoff := time.Now().AddDate(0, 0, -auditRetentionDays)
	shortCutoff := time.Now().AddDate(0, 0, -30)

	var stats RetentionStats
	tag, err := s.pool.Exec(ctx, `DELETE FROM scan_runs WHERE created_at < $1`, scanCutoff)
	if err != nil {
		return stats, fmt.Errorf("retention scan runs: %w", err)
	}
	stats.ScanRuns = tag.RowsAffected()

	tag, err = s.pool.Exec(ctx, `
		DELETE FROM jobs
		WHERE created_at < $1 AND status IN ('succeeded', 'failed', 'dead', 'cancelled')
	`, scanCutoff)
	if err != nil {
		return stats, fmt.Errorf("retention jobs: %w", err)
	}
	stats.Jobs = tag.RowsAffected()

	tag, err = s.pool.Exec(ctx, `DELETE FROM audit_events WHERE created_at < $1`, auditCutoff)
	if err != nil {
		return stats, fmt.Errorf("retention audit events: %w", err)
	}
	stats.AuditEvents = tag.RowsAffected()

	tag, err = s.pool.Exec(ctx, `DELETE FROM webhook_deliveries WHERE received_at < $1`, shortCutoff)
	if err != nil {
		return stats, fmt.Errorf("retention webhook deliveries: %w", err)
	}
	stats.WebhookDeliveries = tag.RowsAffected()

	tag, err = s.pool.Exec(ctx, `
		DELETE FROM user_sessions
		WHERE (expires_at < $1 OR revoked_at IS NOT NULL)
		  AND created_at < $2
	`, time.Now(), shortCutoff)
	if err != nil {
		return stats, fmt.Errorf("retention user sessions: %w", err)
	}
	stats.UserSessions = tag.RowsAffected()

	// Keep the latest map snapshot per repository for the active map; prune
	// superseded snapshots past the retention window.
	tag, err = s.pool.Exec(ctx, `
		DELETE FROM repository_graphs g
		WHERE g.created_at < $1
		  AND g.id <> (
			SELECT latest.id FROM repository_graphs latest
			WHERE latest.repository_id = g.repository_id
			ORDER BY latest.created_at DESC
			LIMIT 1
		  )
	`, scanCutoff)
	if err != nil {
		return stats, fmt.Errorf("retention repository graphs: %w", err)
	}
	stats.RepositoryGraphs = tag.RowsAffected()

	return stats, nil
}
