package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// FindingRecord is the normalized finding input for an upsert.
type FindingRecord struct {
	Engine      string
	Fingerprint string
	Title       string
	Description string
	Severity    string
	Confidence  float64
	CWE         string
	Path        string
	StartLine   int
	EndLine     int
	Evidence    []byte
}

// ScanRun is a scan execution summary.
type ScanRun struct {
	ID           string          `json:"id"`
	RepositoryID string          `json:"repository_id"`
	Kind         string          `json:"kind"`
	Status       string          `json:"status"`
	Outcome      string          `json:"outcome,omitempty"`
	BaseRevision string          `json:"base_revision,omitempty"`
	HeadRevision string          `json:"head_revision,omitempty"`
	Error        string          `json:"error,omitempty"`
	Coverage     json.RawMessage `json:"coverage,omitempty"`
	StartedAt    *time.Time      `json:"started_at,omitempty"`
	FinishedAt   *time.Time      `json:"finished_at,omitempty"`
	CreatedAt    time.Time       `json:"created_at"`
}

// DefaultOrganizationID returns the single organization created by migration.
func (s *Store) DefaultOrganizationID(ctx context.Context) (string, error) {
	var id string
	err := s.pool.QueryRow(ctx, `SELECT id::text FROM organizations WHERE slug = 'default'`).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", fmt.Errorf("default organization is missing; run migrations")
	}
	if err != nil {
		return "", fmt.Errorf("read default organization: %w", err)
	}
	return id, nil
}

// Installation is a synchronized GitHub App installation.
type Installation struct {
	ID             string     `json:"id"`
	InstallationID int64      `json:"installation_id"`
	AccountLogin   string     `json:"account_login"`
	AccountType    string     `json:"account_type"`
	SuspendedAt    *time.Time `json:"suspended_at,omitempty"`
	UpdatedAt      time.Time  `json:"updated_at"`
}

// ListInstallations returns synchronized GitHub App installations.
func (s *Store) ListInstallations(ctx context.Context) ([]Installation, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id::text, installation_id, account_login, account_type, suspended_at, updated_at
		FROM github_installations
		ORDER BY account_login
	`)
	if err != nil {
		return nil, fmt.Errorf("list installations: %w", err)
	}
	defer rows.Close()
	var out []Installation
	for rows.Next() {
		var item Installation
		if err := rows.Scan(&item.ID, &item.InstallationID, &item.AccountLogin, &item.AccountType, &item.SuspendedAt, &item.UpdatedAt); err != nil {
			return nil, fmt.Errorf("scan installation: %w", err)
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

// SetInstallationSuspended marks an installation suspended or active.
func (s *Store) SetInstallationSuspended(ctx context.Context, installationID int64, suspended bool) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE github_installations
		SET suspended_at = CASE WHEN $2 THEN now() ELSE NULL END,
			updated_at = now()
		WHERE installation_id = $1
	`, installationID, suspended)
	if err != nil {
		return fmt.Errorf("set installation suspended: %w", err)
	}
	return nil
}

// RepositoryTarget is the information needed to start a full repository scan.
type RepositoryTarget struct {
	ID             string
	OrganizationID string
	Owner          string
	Name           string
	FullName       string
	DefaultBranch  string
	InstallationID int64
	Archived       bool
}

// ListRepositoriesForScheduledScan returns active repositories ordered by
// least-recent successful scan, bounded by limit.
func (s *Store) ListRepositoriesForScheduledScan(ctx context.Context, limit int) ([]RepositoryTarget, error) {
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	rows, err := s.pool.Query(ctx, `
		SELECT r.id::text, r.organization_id::text, r.owner, r.name, r.full_name,
			r.default_branch, gi.installation_id, r.archived
		FROM repositories r
		JOIN github_installations gi ON gi.id = r.installation_id
		WHERE NOT r.archived AND r.full_name <> 'demo/purplepanther'
		ORDER BY COALESCE((
			SELECT max(sr.created_at)
			FROM scan_runs sr
			WHERE sr.repository_id = r.id AND sr.status = 'succeeded'
		), to_timestamp(0)), r.full_name
		LIMIT $1
	`, limit)
	if err != nil {
		return nil, fmt.Errorf("list repositories for scheduled scan: %w", err)
	}
	defer rows.Close()
	var out []RepositoryTarget
	for rows.Next() {
		var target RepositoryTarget
		if err := rows.Scan(&target.ID, &target.OrganizationID, &target.Owner, &target.Name, &target.FullName,
			&target.DefaultBranch, &target.InstallationID, &target.Archived); err != nil {
			return nil, fmt.Errorf("scan scheduled repository: %w", err)
		}
		out = append(out, target)
	}
	return out, rows.Err()
}

// GetRepositoryTarget returns one repository with its GitHub installation id.
func (s *Store) GetRepositoryTarget(ctx context.Context, id string) (RepositoryTarget, error) {
	var target RepositoryTarget
	err := s.pool.QueryRow(ctx, `
		SELECT r.id::text, r.organization_id::text, r.owner, r.name, r.full_name,
			r.default_branch, gi.installation_id, r.archived
		FROM repositories r
		JOIN github_installations gi ON gi.id = r.installation_id
		WHERE r.id = $1
	`, id).Scan(
		&target.ID,
		&target.OrganizationID,
		&target.Owner,
		&target.Name,
		&target.FullName,
		&target.DefaultBranch,
		&target.InstallationID,
		&target.Archived,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return RepositoryTarget{}, fmt.Errorf("repository not found")
	}
	if err != nil {
		return RepositoryTarget{}, fmt.Errorf("get repository target: %w", err)
	}
	return target, nil
}

// UpsertInstallation records a GitHub App installation and returns its local ID.
func (s *Store) UpsertInstallation(ctx context.Context, organizationID string, installationID int64, login, accountType string) (string, error) {
	var id string
	err := s.pool.QueryRow(ctx, `
		INSERT INTO github_installations (organization_id, installation_id, account_login, account_type)
		VALUES ($1, $2, $3, $4)
		ON CONFLICT (installation_id) DO UPDATE
		SET organization_id = EXCLUDED.organization_id,
			account_login = EXCLUDED.account_login,
			account_type = EXCLUDED.account_type,
			updated_at = now()
		RETURNING id::text
	`, organizationID, installationID, login, accountType).Scan(&id)
	if err != nil {
		return "", fmt.Errorf("upsert installation: %w", err)
	}
	return id, nil
}

// UpsertRepository records a repository and returns its local ID.
func (s *Store) UpsertRepository(ctx context.Context, organizationID, installationID string, githubID int64, owner, name, fullName, defaultBranch string, private, archived bool) (string, error) {
	var id string
	err := s.pool.QueryRow(ctx, `
		INSERT INTO repositories (organization_id, installation_id, github_id, owner, name, full_name, default_branch, private, archived)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
		ON CONFLICT (github_id) DO UPDATE
		SET organization_id = EXCLUDED.organization_id,
			installation_id = EXCLUDED.installation_id,
			owner = EXCLUDED.owner,
			name = EXCLUDED.name,
			full_name = EXCLUDED.full_name,
			default_branch = EXCLUDED.default_branch,
			private = EXCLUDED.private,
			archived = EXCLUDED.archived,
			updated_at = now()
		RETURNING id::text
	`, organizationID, installationID, githubID, owner, name, fullName, defaultBranch, private, archived).Scan(&id)
	if err != nil {
		return "", fmt.Errorf("upsert repository: %w", err)
	}
	return id, nil
}

// BeginWebhookDelivery records a delivery and reports whether the handler
// should process it. A previously failed or partially received delivery is
// retryable; an enqueued or processed delivery is a duplicate.
func (s *Store) BeginWebhookDelivery(ctx context.Context, deliveryID, event, action string) (bool, error) {
	var returned string
	err := s.pool.QueryRow(ctx, `
		INSERT INTO webhook_deliveries (delivery_id, event, action)
		VALUES ($1, $2, NULLIF($3, ''))
		ON CONFLICT (delivery_id) DO UPDATE
		SET event = EXCLUDED.event,
			action = EXCLUDED.action,
			status = 'received',
			last_error = NULL
		WHERE webhook_deliveries.status NOT IN ('enqueued', 'processed')
		RETURNING delivery_id
	`, deliveryID, event, action).Scan(&returned)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("begin webhook delivery: %w", err)
	}
	return true, nil
}

// MarkWebhookDelivery records delivery processing state.
func (s *Store) MarkWebhookDelivery(ctx context.Context, deliveryID, status, lastError string) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE webhook_deliveries
		SET status = $2,
			processed_at = now(),
			last_error = NULLIF($3, '')
		WHERE delivery_id = $1
	`, deliveryID, status, lastError)
	if err != nil {
		return fmt.Errorf("mark webhook delivery: %w", err)
	}
	return nil
}

// CreateScanRun inserts a running scan run.
func (s *Store) CreateScanRun(ctx context.Context, organizationID, repositoryID, kind, baseRevision, headRevision string) (string, error) {
	var id string
	err := s.pool.QueryRow(ctx, `
		INSERT INTO scan_runs (organization_id, repository_id, kind, status, base_revision, head_revision, started_at)
		VALUES ($1, $2, $3, 'running', NULLIF($4, ''), NULLIF($5, ''), now())
		RETURNING id::text
	`, organizationID, repositoryID, kind, baseRevision, headRevision).Scan(&id)
	if err != nil {
		return "", fmt.Errorf("create scan run: %w", err)
	}
	return id, nil
}

// UpdateScanRun finalizes or updates a scan run.
func (s *Store) UpdateScanRun(ctx context.Context, id, status, outcome string, coverage []byte, message string) error {
	if len(coverage) == 0 {
		coverage = []byte(`{}`)
	}
	_, err := s.pool.Exec(ctx, `
		UPDATE scan_runs
		SET status = $2,
			outcome = NULLIF($3, ''),
			coverage = $4::jsonb,
			error = NULLIF($5, ''),
			finished_at = CASE WHEN $2 IN ('succeeded', 'failed', 'cancelled') THEN now() ELSE finished_at END
		WHERE id = $1
	`, id, status, outcome, string(coverage), message)
	if err != nil {
		return fmt.Errorf("update scan run: %w", err)
	}
	return nil
}

// FindingFromRepositoryBaseline reports whether a finding fingerprint was
// already observed by a completed repository/demo baseline scan. Pull request
// scans use this to hide pre-existing findings and block only new findings.
func (s *Store) FindingFromRepositoryBaseline(ctx context.Context, repositoryID, engine, fingerprint string) (bool, error) {
	var exists bool
	err := s.pool.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1
			FROM findings f
			JOIN finding_occurrences o ON o.finding_id = f.id
			JOIN scan_runs sr ON sr.id = o.scan_run_id
			WHERE f.repository_id = $1
			  AND f.engine = $2
			  AND f.fingerprint = $3
			  AND sr.kind IN ('repository', 'in_depth', 'demo')
			  AND sr.status = 'succeeded'
		)
	`, repositoryID, engine, fingerprint).Scan(&exists)
	if err != nil {
		return false, fmt.Errorf("check repository baseline finding: %w", err)
	}
	return exists, nil
}

// HasNewerPullRequestRevision reports whether a newer scan job exists for the
// same pull request and repository at a different head revision. Workers use
// this to fence stale runs from publishing checks/comments.
func (s *Store) HasNewerPullRequestRevision(ctx context.Context, repositoryID string, prNumber int, headSHA string, currentJobCreatedAt time.Time) (bool, error) {
	var newer bool
	err := s.pool.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM jobs j
			WHERE j.kind = 'scan.pull_request'
			  AND j.payload->>'repository_id' = $1
			  AND j.payload->>'number' = $2
			  AND COALESCE(j.payload->>'head_sha', '') <> $3
			  AND j.created_at > $4
			  AND j.status IN ('queued', 'running', 'succeeded')
		)
	`, repositoryID, fmt.Sprintf("%d", prNumber), headSHA, currentJobCreatedAt).Scan(&newer)
	if err != nil {
		return false, fmt.Errorf("check newer pull request revision: %w", err)
	}
	return newer, nil
}

// UpsertFinding inserts or refreshes a finding, then records an occurrence.
func (s *Store) UpsertFinding(ctx context.Context, organizationID, repositoryID, scanRunID, revision string, record FindingRecord) (string, error) {
	if record.Fingerprint == "" {
		record.Fingerprint = record.Engine + ":" + record.Path + ":" + fmt.Sprint(record.StartLine) + ":" + record.Title
	}
	if len(record.Evidence) == 0 {
		record.Evidence = []byte(`{}`)
	}
	var id string
	err := s.pool.QueryRow(ctx, `
		INSERT INTO findings (
			organization_id, repository_id, engine, fingerprint, title, description,
			severity, confidence, cwe, first_seen_at, last_seen_at
		)
		VALUES ($1, $2, $3, $4, $5, NULLIF($6, ''), $7, $8, NULLIF($9, ''), now(), now())
		ON CONFLICT (repository_id, engine, fingerprint) DO UPDATE
		SET title = EXCLUDED.title,
			description = EXCLUDED.description,
			severity = EXCLUDED.severity,
			confidence = EXCLUDED.confidence,
			cwe = EXCLUDED.cwe,
			last_seen_at = now(),
			updated_at = now()
		RETURNING id::text
	`, organizationID, repositoryID, record.Engine, record.Fingerprint, record.Title, record.Description, record.Severity, record.Confidence, record.CWE).Scan(&id)
	if err != nil {
		return "", fmt.Errorf("upsert finding: %w", err)
	}

	_, err = s.pool.Exec(ctx, `
		INSERT INTO finding_occurrences (finding_id, scan_run_id, revision, path, start_line, end_line, evidence)
		VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb)
	`, id, scanRunID, revision, record.Path, record.StartLine, record.EndLine, string(record.Evidence))
	if err != nil {
		return "", fmt.Errorf("insert finding occurrence: %w", err)
	}
	return id, nil
}

// ReconcileFindings marks findings not observed in a completed full-revision
// scan as remediated. Manual risk decisions remain untouched. Call this only
// for complete full-repository scans, never for diff-only PR scans.
func (s *Store) ReconcileFindings(ctx context.Context, repositoryID, scanRunID string, engines []string) (int64, error) {
	tag, err := s.pool.Exec(ctx, `
		UPDATE findings f
		SET status = 'remediated', updated_at = now()
		WHERE f.repository_id = $1
			AND f.engine = ANY($2)
			AND f.status NOT IN ('false_positive', 'risk_accepted', 'suppressed')
			AND NOT EXISTS (
				SELECT 1 FROM finding_occurrences o
				WHERE o.finding_id = f.id AND o.scan_run_id = $3
			)
			AND NOT EXISTS (
				SELECT 1 FROM finding_occurrences ho
				WHERE ho.finding_id = f.id
					AND COALESCE(ho.evidence->>'historical', 'false') = 'true'
			)
	`, repositoryID, engines, scanRunID)
	if err != nil {
		return 0, fmt.Errorf("reconcile findings: %w", err)
	}
	return tag.RowsAffected(), nil
}

// CountNewFindingsForScan returns distinct findings observed by a scan run
// split into findings never seen before and findings with prior occurrences.
func (s *Store) CountNewFindingsForScan(ctx context.Context, scanRunID string) (int, int, error) {
	var current, fresh int
	err := s.pool.QueryRow(ctx, `
		WITH current_findings AS (
			SELECT DISTINCT finding_id FROM finding_occurrences WHERE scan_run_id = $1
		)
		SELECT count(*),
			count(*) FILTER (
				WHERE NOT EXISTS (
					SELECT 1 FROM finding_occurrences prior
					WHERE prior.finding_id = current_findings.finding_id
					  AND prior.scan_run_id <> $1
				)
			)
		FROM current_findings
	`, scanRunID).Scan(&current, &fresh)
	if err != nil {
		return 0, 0, fmt.Errorf("count scan attribution: %w", err)
	}
	return fresh, current - fresh, nil
}

// ListScanRuns returns recent scan runs.
func (s *Store) ListScanRuns(ctx context.Context, limit int, allowedRepositories []string) ([]ScanRun, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := s.pool.Query(ctx, `
		SELECT id::text, repository_id::text, kind, status, COALESCE(outcome, ''),
			COALESCE(base_revision, ''), COALESCE(head_revision, ''), COALESCE(error, ''),
			COALESCE(coverage, '{}'::jsonb)::text,
			started_at, finished_at, created_at
		FROM scan_runs
		WHERE ($2::text[] IS NULL OR repository_id::text = ANY($2))
		ORDER BY created_at DESC
		LIMIT $1
	`, limit, allowedRepositories)
	if err != nil {
		return nil, fmt.Errorf("list scan runs: %w", err)
	}
	defer rows.Close()

	var out []ScanRun
	for rows.Next() {
		var run ScanRun
		var coverage string
		if err := rows.Scan(&run.ID, &run.RepositoryID, &run.Kind, &run.Status, &run.Outcome, &run.BaseRevision, &run.HeadRevision, &run.Error, &coverage, &run.StartedAt, &run.FinishedAt, &run.CreatedAt); err != nil {
			return nil, fmt.Errorf("scan scan run: %w", err)
		}
		if coverage != "" {
			run.Coverage = json.RawMessage(coverage)
		}
		out = append(out, run)
	}
	return out, rows.Err()
}
