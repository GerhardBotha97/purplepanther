package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/purplepanther/purplepanther/internal/verify"
)

// GetVerificationConfig returns a repository's verification runner
// configuration, or a disabled default when unset.
func (s *Store) GetVerificationConfig(ctx context.Context, repositoryID string) (verify.Config, error) {
	out := verify.Config{RepositoryID: repositoryID, Projects: []verify.Project{}}
	var projects []byte
	err := s.pool.QueryRow(ctx, `
		SELECT enabled, projects, COALESCE(updated_by, ''), updated_at
		FROM repository_verification_configs
		WHERE repository_id = $1
	`, repositoryID).Scan(&out.Enabled, &projects, &out.UpdatedBy, &out.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, nil
	}
	if err != nil {
		return verify.Config{}, fmt.Errorf("get verification config: %w", err)
	}
	if len(projects) > 0 {
		if err := json.Unmarshal(projects, &out.Projects); err != nil {
			return verify.Config{}, fmt.Errorf("decode verification config: %w", err)
		}
	}
	if out.Projects == nil {
		out.Projects = []verify.Project{}
	}
	return out, nil
}

// UpsertVerificationConfig writes a repository's verification configuration.
func (s *Store) UpsertVerificationConfig(ctx context.Context, cfg verify.Config) error {
	projects := cfg.Projects
	if projects == nil {
		projects = []verify.Project{}
	}
	data, err := json.Marshal(projects)
	if err != nil {
		return fmt.Errorf("encode verification config: %w", err)
	}
	_, err = s.pool.Exec(ctx, `
		INSERT INTO repository_verification_configs (repository_id, enabled, projects, updated_by)
		VALUES ($1, $2, $3::jsonb, NULLIF($4, ''))
		ON CONFLICT (repository_id) DO UPDATE
		SET enabled = EXCLUDED.enabled,
			projects = EXCLUDED.projects,
			updated_by = EXCLUDED.updated_by,
			updated_at = now()
	`, cfg.RepositoryID, cfg.Enabled, string(data), cfg.UpdatedBy)
	if err != nil {
		return fmt.Errorf("upsert verification config: %w", err)
	}
	return nil
}

// SaveVerificationRun records a completed verification outcome for a
// remediation.
func (s *Store) SaveVerificationRun(ctx context.Context, organizationID, repositoryID, remediationID, status, summary string, result verify.Result) (verify.Run, error) {
	resultJSON, err := json.Marshal(result)
	if err != nil {
		return verify.Run{}, fmt.Errorf("encode verification result: %w", err)
	}
	var run verify.Run
	var createdAt time.Time
	err = s.pool.QueryRow(ctx, `
		INSERT INTO verification_runs (organization_id, repository_id, remediation_id, status, summary, result)
		VALUES ($1, $2, $3, $4, $5, $6::jsonb)
		RETURNING id::text, repository_id::text, remediation_id::text, status, summary, result, created_at
	`, organizationID, repositoryID, remediationID, status, summary, string(resultJSON)).Scan(
		&run.ID,
		&run.RepositoryID,
		&run.RemediationID,
		&run.Status,
		&run.Summary,
		&resultJSON,
		&createdAt,
	)
	if err != nil {
		return verify.Run{}, fmt.Errorf("save verification run: %w", err)
	}
	run.CreatedAt = createdAt
	if len(resultJSON) > 0 {
		_ = json.Unmarshal(resultJSON, &run.Result)
	}
	return run, nil
}

func (s *Store) latestVerificationRun(ctx context.Context, remediationID string) (*verify.Run, error) {
	if remediationID == "" {
		return nil, nil
	}
	var run verify.Run
	var resultJSON []byte
	var createdAt time.Time
	err := s.pool.QueryRow(ctx, `
		SELECT id::text, repository_id::text, remediation_id::text, status, summary, result, created_at
		FROM verification_runs
		WHERE remediation_id = $1
		ORDER BY created_at DESC
		LIMIT 1
	`, remediationID).Scan(
		&run.ID,
		&run.RepositoryID,
		&run.RemediationID,
		&run.Status,
		&run.Summary,
		&resultJSON,
		&createdAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get verification run: %w", err)
	}
	run.CreatedAt = createdAt
	if len(resultJSON) > 0 {
		_ = json.Unmarshal(resultJSON, &run.Result)
	}
	return &run, nil
}
