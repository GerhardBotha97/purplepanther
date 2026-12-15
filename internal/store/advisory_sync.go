package store

import (
	"context"
	"encoding/json"
	"fmt"
)

// StartAdvisorySync records a running advisory synchronization generation.
func (s *Store) StartAdvisorySync(ctx context.Context, source, generation string) (string, error) {
	var id string
	if err := s.pool.QueryRow(ctx, `
		INSERT INTO advisory_sync_runs (source, generation, status)
		VALUES ($1, NULLIF($2, ''), 'running')
		RETURNING id::text
	`, source, generation).Scan(&id); err != nil {
		return "", fmt.Errorf("start advisory sync: %w", err)
	}
	return id, nil
}

// FinishAdvisorySync marks an advisory sync run succeeded or failed with stats.
func (s *Store) FinishAdvisorySync(ctx context.Context, id, status, message string, stats any) error {
	if status != "succeeded" && status != "failed" {
		return fmt.Errorf("invalid advisory sync status %q", status)
	}
	raw := []byte(`{}`)
	if stats != nil {
		var err error
		raw, err = json.Marshal(stats)
		if err != nil {
			return fmt.Errorf("encode advisory sync stats: %w", err)
		}
	}
	if _, err := s.pool.Exec(ctx, `
		UPDATE advisory_sync_runs
		SET status = $2,
			error = NULLIF($3, ''),
			stats = $4::jsonb,
			finished_at = now()
		WHERE id = $1
	`, id, status, message, string(raw)); err != nil {
		return fmt.Errorf("finish advisory sync: %w", err)
	}
	return nil
}
