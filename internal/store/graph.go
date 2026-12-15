package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// RepositoryGraph is a persisted functionality graph snapshot.
type RepositoryGraph struct {
	ID           string          `json:"id"`
	RepositoryID string          `json:"repository_id"`
	ScanRunID    string          `json:"scan_run_id,omitempty"`
	Revision     string          `json:"revision,omitempty"`
	Graph        json.RawMessage `json:"graph"`
	CreatedAt    time.Time       `json:"created_at"`
}

// SaveRepositoryGraph stores a functionality graph snapshot for a scan revision.
func (s *Store) SaveRepositoryGraph(ctx context.Context, organizationID, repositoryID, scanRunID, revision string, graph []byte) error {
	if len(graph) == 0 {
		graph = []byte(`{}`)
	}
	_, err := s.pool.Exec(ctx, `
		INSERT INTO repository_graphs (organization_id, repository_id, scan_run_id, revision, graph)
		VALUES ($1, $2, NULLIF($3, '')::uuid, NULLIF($4, ''), $5::jsonb)
	`, organizationID, repositoryID, scanRunID, revision, string(graph))
	if err != nil {
		return fmt.Errorf("save repository graph: %w", err)
	}
	return nil
}

// ListRepositoriesWithoutGraph returns repositories that have no map snapshot
// yet and no active map job. Repositories whose map job went dead in the last
// 24 hours are skipped so the background backfill does not loop forever on
// inaccessible repositories.
func (s *Store) ListRepositoriesWithoutGraph(ctx context.Context, limit int) ([]RepositoryTarget, error) {
	if limit <= 0 || limit > 100 {
		limit = 5
	}
	rows, err := s.pool.Query(ctx, `
		SELECT r.id::text, r.organization_id::text, r.owner, r.name, r.full_name,
			r.default_branch, gi.installation_id, r.archived
		FROM repositories r
		JOIN github_installations gi ON gi.id = r.installation_id
		WHERE NOT EXISTS (
			SELECT 1 FROM repository_graphs g WHERE g.repository_id = r.id
		)
		AND NOT EXISTS (
			SELECT 1 FROM jobs j
			WHERE j.kind = 'graph.repository'
			  AND j.payload->>'repository_id' = r.id::text
			  AND (
				j.status IN ('queued', 'running')
				OR (j.status = 'dead' AND COALESCE(j.finished_at, j.updated_at) > now() - interval '24 hours')
			  )
		)
		ORDER BY r.full_name
		LIMIT $1
	`, limit)
	if err != nil {
		return nil, fmt.Errorf("list repositories without graph: %w", err)
	}
	defer rows.Close()
	var out []RepositoryTarget
	for rows.Next() {
		var target RepositoryTarget
		if err := rows.Scan(
			&target.ID,
			&target.OrganizationID,
			&target.Owner,
			&target.Name,
			&target.FullName,
			&target.DefaultBranch,
			&target.InstallationID,
			&target.Archived,
		); err != nil {
			return nil, fmt.Errorf("scan repository without graph: %w", err)
		}
		out = append(out, target)
	}
	return out, rows.Err()
}

// CountActiveRepositoryGraphJobs reports queued or running graph jobs.
func (s *Store) CountActiveRepositoryGraphJobs(ctx context.Context) (int, error) {
	var count int
	if err := s.pool.QueryRow(ctx, `
		SELECT count(*) FROM jobs
		WHERE kind = 'graph.repository' AND status IN ('queued', 'running')
	`).Scan(&count); err != nil {
		return 0, fmt.Errorf("count active repository graph jobs: %w", err)
	}
	return count, nil
}

// LatestRepositoryGraph returns the most recent graph snapshot for a repository.
func (s *Store) LatestRepositoryGraph(ctx context.Context, repositoryID string) (RepositoryGraph, error) {
	var out RepositoryGraph
	var graph []byte
	err := s.pool.QueryRow(ctx, `
		SELECT id::text, repository_id::text, COALESCE(scan_run_id::text, ''),
			COALESCE(revision, ''), graph, created_at
		FROM repository_graphs
		WHERE repository_id = $1
		ORDER BY created_at DESC
		LIMIT 1
	`, repositoryID).Scan(&out.ID, &out.RepositoryID, &out.ScanRunID, &out.Revision, &graph, &out.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return RepositoryGraph{}, fmt.Errorf("repository graph not found")
	}
	if err != nil {
		return RepositoryGraph{}, fmt.Errorf("get repository graph: %w", err)
	}
	out.Graph = json.RawMessage(graph)
	return out, nil
}
