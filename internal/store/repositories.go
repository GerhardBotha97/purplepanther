package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// RepositoryDetail is a repository with aggregate counts.
type RepositoryDetail struct {
	Repository
	Findings int `json:"findings"`
	Scans    int `json:"scans"`
	SBOMs    int `json:"sboms"`
}

// RepositorySettings is the per-repository policy boundary.
type RepositorySettings struct {
	RepositoryID      string    `json:"repository_id"`
	Enforcement       bool      `json:"enforcement"`
	SeverityThreshold string    `json:"severity_threshold"`
	DeniedLicenses    []string  `json:"denied_licenses"`
	UpdatedAt         time.Time `json:"updated_at"`
}

// GetRepository returns one repository with aggregate counts.
func (s *Store) GetRepository(ctx context.Context, id string) (RepositoryDetail, error) {
	var detail RepositoryDetail
	err := s.pool.QueryRow(ctx, `
		SELECT r.id::text, r.owner, r.name, r.full_name, r.default_branch, r.private, r.archived, r.created_at,
			(SELECT count(*) FROM findings f WHERE f.repository_id = r.id),
			(SELECT count(*) FROM scan_runs sr WHERE sr.repository_id = r.id),
			(SELECT count(*) FROM sbom_artifacts sa WHERE sa.repository_id = r.id)
		FROM repositories r
		WHERE r.id = $1
	`, id).Scan(
		&detail.ID, &detail.Owner, &detail.Name, &detail.FullName, &detail.DefaultBranch, &detail.Private, &detail.Archived, &detail.CreatedAt,
		&detail.Findings, &detail.Scans, &detail.SBOMs,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return RepositoryDetail{}, fmt.Errorf("repository not found")
	}
	if err != nil {
		return RepositoryDetail{}, fmt.Errorf("get repository: %w", err)
	}
	return detail, nil
}

// GetRepositorySettings returns settings or safe defaults when unset.
func (s *Store) GetRepositorySettings(ctx context.Context, repositoryID string) (RepositorySettings, error) {
	settings := RepositorySettings{
		RepositoryID:      repositoryID,
		SeverityThreshold: "high",
		DeniedLicenses:    []string{"AGPL-3.0-only"},
	}
	err := s.pool.QueryRow(ctx, `
		SELECT enforcement, severity_threshold, denied_licenses, updated_at
		FROM repository_settings
		WHERE repository_id = $1
	`, repositoryID).Scan(&settings.Enforcement, &settings.SeverityThreshold, &settings.DeniedLicenses, &settings.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return settings, nil
	}
	if err != nil {
		return RepositorySettings{}, fmt.Errorf("get repository settings: %w", err)
	}
	return settings, nil
}

// UpsertRepositorySettings writes the repository policy boundary.
func (s *Store) UpsertRepositorySettings(ctx context.Context, settings RepositorySettings) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO repository_settings (repository_id, enforcement, severity_threshold, denied_licenses)
		VALUES ($1, $2, $3, $4)
		ON CONFLICT (repository_id) DO UPDATE
		SET enforcement = EXCLUDED.enforcement,
			severity_threshold = EXCLUDED.severity_threshold,
			denied_licenses = EXCLUDED.denied_licenses,
			updated_at = now()
	`, settings.RepositoryID, settings.Enforcement, settings.SeverityThreshold, settings.DeniedLicenses)
	if err != nil {
		return fmt.Errorf("upsert repository settings: %w", err)
	}
	return nil
}
