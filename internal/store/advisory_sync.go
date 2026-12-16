package store

import (
	"context"
	"encoding/json"
	"fmt"
	"time"
)

// AdvisorySyncRun is one persisted advisory/OSV database synchronization run.
type AdvisorySyncRun struct {
	ID         string          `json:"id"`
	Source     string          `json:"source"`
	Generation string          `json:"generation,omitempty"`
	Status     string          `json:"status"`
	Error      string          `json:"error,omitempty"`
	Stats      json.RawMessage `json:"stats,omitempty"`
	StartedAt  time.Time       `json:"started_at"`
	FinishedAt *time.Time      `json:"finished_at,omitempty"`
}

// ListAdvisorySyncRuns returns recent advisory sync runs and OSV database
// download stats for operations monitoring.
func (s *Store) ListAdvisorySyncRuns(ctx context.Context, limit int) ([]AdvisorySyncRun, error) {
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	rows, err := s.pool.Query(ctx, `
		SELECT id::text, source, COALESCE(generation, ''), status, COALESCE(error, ''),
			COALESCE(stats, '{}'::jsonb)::text, started_at, finished_at
		FROM advisory_sync_runs
		ORDER BY started_at DESC
		LIMIT $1
	`, limit)
	if err != nil {
		return nil, fmt.Errorf("list advisory sync runs: %w", err)
	}
	defer rows.Close()
	var out []AdvisorySyncRun
	for rows.Next() {
		var run AdvisorySyncRun
		var stats string
		if err := rows.Scan(&run.ID, &run.Source, &run.Generation, &run.Status, &run.Error, &stats, &run.StartedAt, &run.FinishedAt); err != nil {
			return nil, fmt.Errorf("scan advisory sync run: %w", err)
		}
		if stats != "" {
			run.Stats = json.RawMessage(stats)
		}
		out = append(out, run)
	}
	return out, rows.Err()
}

// SyncedAdvisory is a non-withdrawn advisory row from a synced generation.
type SyncedAdvisory struct {
	ID       string
	Summary  string
	Details  string
	Aliases  []byte
	Severity []byte
	Affected []byte
}

// ListSyncedAdvisories returns active (non-withdrawn) advisories synced from
// OSV, newest modified first.
func (s *Store) ListSyncedAdvisories(ctx context.Context) ([]SyncedAdvisory, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, COALESCE(summary, ''), COALESCE(details, ''), aliases, severity, affected
		FROM advisories
		WHERE source = 'osv' AND withdrawn_at IS NULL
		ORDER BY modified_at DESC NULLS LAST, id
	`)
	if err != nil {
		return nil, fmt.Errorf("list synced advisories: %w", err)
	}
	defer rows.Close()
	var out []SyncedAdvisory
	for rows.Next() {
		var record SyncedAdvisory
		if err := rows.Scan(&record.ID, &record.Summary, &record.Details, &record.Aliases, &record.Severity, &record.Affected); err != nil {
			return nil, fmt.Errorf("scan synced advisory: %w", err)
		}
		out = append(out, record)
	}
	return out, rows.Err()
}

// OSVPackage is a distinct inventory package version to query against OSV.
type OSVPackage struct {
	Ecosystem string
	Name      string
	Version   string
}

// ListOSVPackages returns distinct package versions currently in inventory.
func (s *Store) ListOSVPackages(ctx context.Context, limit int) ([]OSVPackage, error) {
	if limit <= 0 || limit > 10000 {
		limit = 5000
	}
	rows, err := s.pool.Query(ctx, `
		SELECT DISTINCT ecosystem, name, version
		FROM packages
		WHERE version <> ''
		ORDER BY ecosystem, name, version
		LIMIT $1
	`, limit)
	if err != nil {
		return nil, fmt.Errorf("list osv packages: %w", err)
	}
	defer rows.Close()
	var out []OSVPackage
	for rows.Next() {
		var pkg OSVPackage
		if err := rows.Scan(&pkg.Ecosystem, &pkg.Name, &pkg.Version); err != nil {
			return nil, fmt.Errorf("scan osv package: %w", err)
		}
		out = append(out, pkg)
	}
	return out, rows.Err()
}

// AdvisoryRecord is one normalized advisory written by a sync generation.
type AdvisoryRecord struct {
	ID         string
	Summary    string
	Details    string
	Aliases    []byte
	Severity   []byte
	Affected   []byte
	ModifiedAt string
	RawDigest  string
}

// ApplyAdvisoryGeneration atomically upserts the current generation and marks
// advisories missing from the generation as withdrawn (withdrawal replay).
func (s *Store) ApplyAdvisoryGeneration(ctx context.Context, source string, records []AdvisoryRecord) (int, int, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, 0, fmt.Errorf("begin advisory generation: %w", err)
	}
	defer tx.Rollback(ctx)
	ids := make([]string, 0, len(records))
	upserted := 0
	for _, record := range records {
		if record.ID == "" {
			continue
		}
		if len(record.Aliases) == 0 {
			record.Aliases = []byte(`[]`)
		}
		if len(record.Severity) == 0 {
			record.Severity = []byte(`[]`)
		}
		if len(record.Affected) == 0 {
			record.Affected = []byte(`[]`)
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO advisories (id, source, summary, details, aliases, severity, affected, modified_at, withdrawn_at, raw_digest)
			VALUES ($1, $2, $3, $4, $5::jsonb, $6::jsonb, $7::jsonb, NULLIF($8, '')::timestamptz, NULL, $9)
			ON CONFLICT (id) DO UPDATE
			SET source = EXCLUDED.source,
				summary = EXCLUDED.summary,
				details = EXCLUDED.details,
				aliases = EXCLUDED.aliases,
				severity = EXCLUDED.severity,
				affected = EXCLUDED.affected,
				modified_at = EXCLUDED.modified_at,
				withdrawn_at = NULL,
				raw_digest = EXCLUDED.raw_digest
		`, record.ID, source, record.Summary, record.Details, string(record.Aliases), string(record.Severity), string(record.Affected), record.ModifiedAt, record.RawDigest); err != nil {
			return 0, 0, fmt.Errorf("upsert advisory %s: %w", record.ID, err)
		}
		ids = append(ids, record.ID)
		upserted++
	}
	tag, err := tx.Exec(ctx, `
		UPDATE advisories
		SET withdrawn_at = now()
		WHERE source = $1
		  AND withdrawn_at IS NULL
		  AND NOT (id = ANY($2::text[]))
	`, source, ids)
	if err != nil {
		return 0, 0, fmt.Errorf("withdraw missing advisories: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, 0, fmt.Errorf("commit advisory generation: %w", err)
	}
	return upserted, int(tag.RowsAffected()), nil
}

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
