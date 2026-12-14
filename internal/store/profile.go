package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// RepositoryProfile is a persisted repository discovery result.
type RepositoryProfile struct {
	ID           string          `json:"id"`
	RepositoryID string          `json:"repository_id"`
	ScanRunID    string          `json:"scan_run_id,omitempty"`
	Revision     string          `json:"revision,omitempty"`
	Profile      json.RawMessage `json:"profile"`
	CreatedAt    time.Time       `json:"created_at"`
}

// SaveRepositoryProfile stores a discovery profile for a scan revision.
func (s *Store) SaveRepositoryProfile(ctx context.Context, organizationID, repositoryID, scanRunID, revision string, profile []byte) error {
	if len(profile) == 0 {
		profile = []byte(`{}`)
	}
	_, err := s.pool.Exec(ctx, `
		INSERT INTO repository_profiles (organization_id, repository_id, scan_run_id, revision, profile)
		VALUES ($1, $2, NULLIF($3, '')::uuid, NULLIF($4, ''), $5::jsonb)
	`, organizationID, repositoryID, scanRunID, revision, string(profile))
	if err != nil {
		return fmt.Errorf("save repository profile: %w", err)
	}
	return nil
}

// LatestRepositoryProfile returns the most recent profile for a repository.
func (s *Store) LatestRepositoryProfile(ctx context.Context, repositoryID string) (RepositoryProfile, error) {
	var out RepositoryProfile
	var profile []byte
	err := s.pool.QueryRow(ctx, `
		SELECT id::text, repository_id::text, COALESCE(scan_run_id::text, ''),
			COALESCE(revision, ''), profile, created_at
		FROM repository_profiles
		WHERE repository_id = $1
		ORDER BY created_at DESC
		LIMIT 1
	`, repositoryID).Scan(&out.ID, &out.RepositoryID, &out.ScanRunID, &out.Revision, &profile, &out.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return RepositoryProfile{}, fmt.Errorf("repository profile not found")
	}
	if err != nil {
		return RepositoryProfile{}, fmt.Errorf("get repository profile: %w", err)
	}
	out.Profile = json.RawMessage(profile)
	return out, nil
}
