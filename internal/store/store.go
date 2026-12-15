package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Store owns the PostgreSQL connection pool.
type Store struct {
	pool *pgxpool.Pool
}

// Open creates and verifies a PostgreSQL pool.
func Open(ctx context.Context, databaseURL string) (*Store, error) {
	cfg, err := pgxpool.ParseConfig(databaseURL)
	if err != nil {
		return nil, fmt.Errorf("parse database url: %w", err)
	}
	cfg.MaxConns = 10
	cfg.MinConns = 1
	cfg.MaxConnLifetime = time.Hour
	cfg.MaxConnIdleTime = 10 * time.Minute

	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping database: %w", err)
	}
	return &Store{pool: pool}, nil
}

// Close releases the pool.
func (s *Store) Close() {
	s.pool.Close()
}

// Ping checks database reachability.
func (s *Store) Ping(ctx context.Context) error {
	return s.pool.Ping(ctx)
}

// Overview is the console summary payload.
type Overview struct {
	Repositories int `json:"repositories"`
	Findings     int `json:"findings"`
	OpenFindings int `json:"open_findings"`
	Critical     int `json:"critical"`
	High         int `json:"high"`
	Medium       int `json:"medium"`
	Low          int `json:"low"`
	Unknown      int `json:"unknown"`
	OpenJobs     int `json:"open_jobs"`
	Scans7d      int `json:"scans_7d"`
	Findings7d   int `json:"findings_7d"`
}

// Overview returns current counts for the console. A nil repository list means
// organization-wide access; an empty list means no repository access.
func (s *Store) Overview(ctx context.Context, allowedRepositories []string) (Overview, error) {
	var out Overview
	err := s.pool.QueryRow(ctx, `
		WITH scoped AS (
			SELECT f.*, COALESCE(f.severity_override, f.severity) AS effective_severity
			FROM findings f
			WHERE ($1::text[] IS NULL OR f.repository_id::text = ANY($1))
		)
		SELECT
			(SELECT count(*) FROM repositories r
			 WHERE ($1::text[] IS NULL OR r.id::text = ANY($1))),
			(SELECT count(*) FROM scoped),
			(SELECT count(*) FROM scoped f WHERE f.status NOT IN ('false_positive', 'risk_accepted', 'suppressed', 'remediated')),
			(SELECT count(*) FROM scoped f WHERE f.status NOT IN ('false_positive', 'risk_accepted', 'suppressed', 'remediated') AND f.effective_severity = 'critical'),
			(SELECT count(*) FROM scoped f WHERE f.status NOT IN ('false_positive', 'risk_accepted', 'suppressed', 'remediated') AND f.effective_severity = 'high'),
			(SELECT count(*) FROM scoped f WHERE f.status NOT IN ('false_positive', 'risk_accepted', 'suppressed', 'remediated') AND f.effective_severity = 'medium'),
			(SELECT count(*) FROM scoped f WHERE f.status NOT IN ('false_positive', 'risk_accepted', 'suppressed', 'remediated') AND f.effective_severity = 'low'),
			(SELECT count(*) FROM scoped f WHERE f.status NOT IN ('false_positive', 'risk_accepted', 'suppressed', 'remediated') AND f.effective_severity NOT IN ('critical', 'high', 'medium', 'low')),
			(SELECT count(*) FROM jobs j
			 WHERE j.status = 'queued'
			   AND ($1::text[] IS NULL OR j.repository_id IS NULL OR j.repository_id::text = ANY($1))),
			(SELECT count(*) FROM scan_runs sr
			 WHERE sr.created_at >= now() - interval '7 days'
			   AND ($1::text[] IS NULL OR sr.repository_id::text = ANY($1))),
			(SELECT count(*) FROM scoped f
			 WHERE f.first_seen_at >= now() - interval '7 days')
	`, allowedRepositories).Scan(
		&out.Repositories,
		&out.Findings,
		&out.OpenFindings,
		&out.Critical,
		&out.High,
		&out.Medium,
		&out.Low,
		&out.Unknown,
		&out.OpenJobs,
		&out.Scans7d,
		&out.Findings7d,
	)
	if err != nil {
		return Overview{}, fmt.Errorf("overview: %w", err)
	}
	return out, nil
}

// Repository is a repository visible to the console.
type Repository struct {
	ID              string     `json:"id"`
	Owner           string     `json:"owner"`
	Name            string     `json:"name"`
	FullName        string     `json:"full_name"`
	DefaultBranch   string     `json:"default_branch"`
	Private         bool       `json:"private"`
	Archived        bool       `json:"archived"`
	CreatedAt       time.Time  `json:"created_at"`
	GraphID         string     `json:"graph_id,omitempty"`
	GraphRevision   string     `json:"graph_revision,omitempty"`
	GraphUpdatedAt  *time.Time `json:"graph_updated_at,omitempty"`
	GraphNodes      int        `json:"graph_nodes,omitempty"`
	GraphEdges      int        `json:"graph_edges,omitempty"`
	GraphSubsystems int        `json:"graph_subsystems,omitempty"`
	GraphStatus     string     `json:"graph_status"`
	GraphError      string     `json:"graph_error,omitempty"`
	OpenFindings    int        `json:"open_findings"`
}

// ListRepositories returns repositories ordered by full name, including latest
// map metadata and active finding counts for the map roster.
func (s *Store) ListRepositories(ctx context.Context, limit int, allowedRepositories []string) ([]Repository, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := s.pool.Query(ctx, `
		SELECT r.id::text, r.owner, r.name, r.full_name, r.default_branch, r.private, r.archived, r.created_at,
			COALESCE(g.id::text, ''), COALESCE(g.revision, ''), COALESCE(g.created_at, to_timestamp(0)),
			COALESCE((g.graph->'stats'->>'nodes')::int, 0),
			COALESCE((g.graph->'stats'->>'edges')::int, 0),
			COALESCE((g.graph->'stats'->>'subsystems')::int, 0),
			(SELECT count(*) FROM findings f
			 WHERE f.repository_id = r.id
			   AND f.status NOT IN ('remediated', 'resolved', 'false_positive', 'closed', 'dismissed'))::int,
			COALESCE(gj.status, ''), COALESCE(gj.last_error, '')
		FROM repositories r
		LEFT JOIN LATERAL (
			SELECT g.id, g.revision, g.created_at, g.graph
			FROM repository_graphs g
			WHERE g.repository_id = r.id
			ORDER BY g.created_at DESC
			LIMIT 1
		) g ON true
		LEFT JOIN LATERAL (
			SELECT j.status, j.last_error
			FROM jobs j
			WHERE j.kind = 'graph.repository'
			  AND j.payload->>'repository_id' = r.id::text
			ORDER BY j.created_at DESC
			LIMIT 1
		) gj ON true
		WHERE ($2::text[] IS NULL OR r.id::text = ANY($2))
		ORDER BY r.full_name
		LIMIT $1
	`, limit, allowedRepositories)
	if err != nil {
		return nil, fmt.Errorf("list repositories: %w", err)
	}
	defer rows.Close()

	var out []Repository
	for rows.Next() {
		var repo Repository
		var graphUpdated time.Time
		var jobStatus, jobError string
		if err := rows.Scan(
			&repo.ID, &repo.Owner, &repo.Name, &repo.FullName, &repo.DefaultBranch,
			&repo.Private, &repo.Archived, &repo.CreatedAt,
			&repo.GraphID, &repo.GraphRevision, &graphUpdated,
			&repo.GraphNodes, &repo.GraphEdges, &repo.GraphSubsystems, &repo.OpenFindings,
			&jobStatus, &jobError,
		); err != nil {
			return nil, fmt.Errorf("scan repository: %w", err)
		}
		if repo.GraphID != "" {
			updated := graphUpdated
			repo.GraphUpdatedAt = &updated
			repo.GraphStatus = "ready"
		} else {
			switch jobStatus {
			case "queued", "running":
				repo.GraphStatus = "building"
			case "dead", "failed":
				repo.GraphStatus = "failed"
				if len(jobError) > 240 {
					jobError = jobError[:240] + "…"
				}
				repo.GraphError = jobError
			default:
				repo.GraphStatus = "pending"
			}
		}
		out = append(out, repo)
	}
	return out, rows.Err()
}

// Finding is a normalized finding with its latest occurrence location.
type Finding struct {
	ID               string    `json:"id"`
	RepositoryID     string    `json:"repository_id"`
	Engine           string    `json:"engine"`
	Fingerprint      string    `json:"fingerprint"`
	Title            string    `json:"title"`
	Severity         string    `json:"severity"`
	DetectedSeverity string    `json:"detected_severity"`
	SeverityAdjusted bool      `json:"severity_adjusted"`
	Status           string    `json:"status"`
	CWE              string    `json:"cwe,omitempty"`
	Confidence       float64   `json:"confidence,omitempty"`
	Path             string    `json:"path,omitempty"`
	StartLine        int       `json:"start_line,omitempty"`
	EndLine          int       `json:"end_line,omitempty"`
	FirstSeenAt      time.Time `json:"first_seen_at"`
	LastSeenAt       time.Time `json:"last_seen_at"`
}

// FindingQuery controls server-side finding filtering and pagination.
type FindingQuery struct {
	Limit               int
	Offset              int
	AllowedRepositories []string
	RepositoryID        string
	Engine              string
	Severity            string
	Status              string
	Search              string
}

// ListFindings returns a filtered page of findings and the total matching count.
func (s *Store) ListFindings(ctx context.Context, query FindingQuery) ([]Finding, int, error) {
	limit := query.Limit
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	offset := query.Offset
	if offset < 0 {
		offset = 0
	}
	search := ""
	if trimmed := strings.TrimSpace(query.Search); trimmed != "" {
		search = "%" + trimmed + "%"
	}
	count, err := s.countFindings(ctx, query, search)
	if err != nil {
		return nil, 0, err
	}
	rows, err := s.pool.Query(ctx, `
		SELECT
			f.id::text,
			f.repository_id::text,
			f.engine,
			f.fingerprint,
			f.title,
			COALESCE(f.severity_override, f.severity) AS severity,
			f.severity AS detected_severity,
			(f.severity_override IS NOT NULL) AS severity_adjusted,
			f.status,
			COALESCE(f.cwe, ''),
			COALESCE(f.confidence, 0),
			COALESCE(o.path, ''),
			COALESCE(o.start_line, 0),
			COALESCE(o.end_line, 0),
			f.first_seen_at,
			f.last_seen_at
		FROM findings f
		LEFT JOIN LATERAL (
			SELECT path, start_line, end_line
			FROM finding_occurrences
			WHERE finding_id = f.id
			ORDER BY created_at DESC
			LIMIT 1
		) o ON true
		WHERE ($1::text[] IS NULL OR f.repository_id::text = ANY($1))
			AND ($2 = '' OR f.repository_id::text = $2)
			AND ($3 = '' OR f.engine = $3)
			AND ($4 = '' OR COALESCE(f.severity_override, f.severity) = $4)
			AND ($5 = '' OR f.status = $5)
			AND ($6 = '' OR f.title ILIKE $6 OR COALESCE(f.description, '') ILIKE $6 OR COALESCE(o.path, '') ILIKE $6)
		ORDER BY f.last_seen_at DESC, f.id DESC
		LIMIT $7 OFFSET $8
	`, query.AllowedRepositories, query.RepositoryID, query.Engine, query.Severity, query.Status, search, limit, offset)
	if err != nil {
		return nil, 0, fmt.Errorf("list findings: %w", err)
	}
	defer rows.Close()

	var out []Finding
	for rows.Next() {
		var finding Finding
		if err := rows.Scan(
			&finding.ID,
			&finding.RepositoryID,
			&finding.Engine,
			&finding.Fingerprint,
			&finding.Title,
			&finding.Severity,
			&finding.DetectedSeverity,
			&finding.SeverityAdjusted,
			&finding.Status,
			&finding.CWE,
			&finding.Confidence,
			&finding.Path,
			&finding.StartLine,
			&finding.EndLine,
			&finding.FirstSeenAt,
			&finding.LastSeenAt,
		); err != nil {
			return nil, 0, fmt.Errorf("scan finding: %w", err)
		}
		out = append(out, finding)
	}
	return out, count, rows.Err()
}

func (s *Store) countFindings(ctx context.Context, query FindingQuery, search string) (int, error) {
	var total int
	err := s.pool.QueryRow(ctx, `
		SELECT COUNT(*)
		FROM findings f
		LEFT JOIN LATERAL (
			SELECT path
			FROM finding_occurrences
			WHERE finding_id = f.id
			ORDER BY created_at DESC
			LIMIT 1
		) o ON true
		WHERE ($1::text[] IS NULL OR f.repository_id::text = ANY($1))
			AND ($2 = '' OR f.repository_id::text = $2)
			AND ($3 = '' OR f.engine = $3)
			AND ($4 = '' OR COALESCE(f.severity_override, f.severity) = $4)
			AND ($5 = '' OR f.status = $5)
			AND ($6 = '' OR f.title ILIKE $6 OR COALESCE(f.description, '') ILIKE $6 OR COALESCE(o.path, '') ILIKE $6)
	`, query.AllowedRepositories, query.RepositoryID, query.Engine, query.Severity, query.Status, search).Scan(&total)
	if err != nil {
		return 0, fmt.Errorf("count findings: %w", err)
	}
	return total, nil
}

// Job is a claimed or listed job.
type Job struct {
	ID          string     `json:"id"`
	Kind        string     `json:"kind"`
	Payload     []byte     `json:"-"`
	Status      string     `json:"status"`
	Attempts    int        `json:"attempts"`
	MaxAttempts int        `json:"max_attempts"`
	LeaseOwner  string     `json:"-"`
	RunAt       time.Time  `json:"run_at"`
	CreatedAt   time.Time  `json:"created_at"`
	FinishedAt  *time.Time `json:"finished_at,omitempty"`
}

// EnqueueJob inserts a job unless an active job already exists for the dedupe key.
// An empty dedupe key disables deduplication. It returns an empty ID when a
// duplicate was skipped.
func (s *Store) EnqueueJob(ctx context.Context, kind string, payload []byte, dedupeKey string) (string, error) {
	if len(payload) == 0 {
		payload = []byte(`{}`)
	}
	var id string
	err := s.pool.QueryRow(ctx, `
		INSERT INTO jobs (kind, payload, dedupe_key)
		VALUES ($1, $2::jsonb, NULLIF($3, ''))
		ON CONFLICT (dedupe_key)
			WHERE dedupe_key IS NOT NULL AND status IN ('queued', 'running')
			DO NOTHING
		RETURNING id::text
	`, kind, string(payload), dedupeKey).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("enqueue job: %w", err)
	}
	return id, nil
}

// ClaimJob leases the next queued job using SKIP LOCKED.
func (s *Store) ClaimJob(ctx context.Context, owner string, lease time.Duration) (*Job, error) {
	var job Job
	err := s.pool.QueryRow(ctx, `
		WITH candidate AS (
			SELECT id
			FROM jobs
			WHERE status = 'queued' AND run_at <= now()
			ORDER BY priority DESC, run_at, created_at
			FOR UPDATE SKIP LOCKED
			LIMIT 1
		)
		UPDATE jobs j
		SET status = 'running',
			lease_owner = $1,
			lease_expires_at = now() + make_interval(secs => $2),
			attempts = attempts + 1,
			updated_at = now()
		FROM candidate c
		WHERE j.id = c.id
		RETURNING
			j.id::text,
			j.kind,
			j.payload,
			j.status,
			j.attempts,
			j.max_attempts,
			COALESCE(j.lease_owner, ''),
			j.run_at,
			j.created_at,
			j.finished_at
	`, owner, int(lease.Seconds())).Scan(
		&job.ID,
		&job.Kind,
		&job.Payload,
		&job.Status,
		&job.Attempts,
		&job.MaxAttempts,
		&job.LeaseOwner,
		&job.RunAt,
		&job.CreatedAt,
		&job.FinishedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("claim job: %w", err)
	}
	return &job, nil
}

// CompleteJob marks a leased job succeeded. It reports an error if the lease
// was lost, which prevents a late worker from overwriting newer state.
func (s *Store) CompleteJob(ctx context.Context, id, owner string) error {
	tag, err := s.pool.Exec(ctx, `
		UPDATE jobs
		SET status = 'succeeded',
			lease_owner = NULL,
			lease_expires_at = NULL,
			updated_at = now(),
			finished_at = now()
		WHERE id = $1 AND status = 'running' AND lease_owner = $2
	`, id, owner)
	if err != nil {
		return fmt.Errorf("complete job: %w", err)
	}
	if tag.RowsAffected() != 1 {
		return fmt.Errorf("complete job %s: lease lost", id)
	}
	return nil
}

// FailJob records a failure and either retries with bounded backoff or marks
// the job dead after max_attempts.
func (s *Store) FailJob(ctx context.Context, id, owner, message string) error {
	tag, err := s.pool.Exec(ctx, `
		UPDATE jobs
		SET status = CASE WHEN attempts >= max_attempts THEN 'dead' ELSE 'queued' END,
			run_at = CASE
				WHEN attempts >= max_attempts THEN run_at
				ELSE now() + make_interval(secs => LEAST(300, (5 * power(2, attempts))::int))
			END,
			last_error = $3,
			lease_owner = NULL,
			lease_expires_at = NULL,
			updated_at = now(),
			finished_at = CASE WHEN attempts >= max_attempts THEN now() ELSE NULL END
		WHERE id = $1 AND status = 'running' AND lease_owner = $2
	`, id, owner, message)
	if err != nil {
		return fmt.Errorf("fail job: %w", err)
	}
	if tag.RowsAffected() != 1 {
		return fmt.Errorf("fail job %s: lease lost", id)
	}
	return nil
}

// ReapExpiredJobs returns expired leases to the queue or marks them dead.
func (s *Store) ReapExpiredJobs(ctx context.Context) (int64, error) {
	tag, err := s.pool.Exec(ctx, `
		UPDATE jobs
		SET status = CASE WHEN attempts >= max_attempts THEN 'dead' ELSE 'queued' END,
			run_at = CASE WHEN attempts >= max_attempts THEN run_at ELSE now() END,
			last_error = 'lease expired',
			lease_owner = NULL,
			lease_expires_at = NULL,
			updated_at = now(),
			finished_at = CASE WHEN attempts >= max_attempts THEN now() ELSE NULL END
		WHERE status = 'running' AND lease_expires_at < now()
	`)
	if err != nil {
		return 0, fmt.Errorf("reap expired jobs: %w", err)
	}
	return tag.RowsAffected(), nil
}

// ListJobs returns recent jobs for operations views.
func (s *Store) ListJobs(ctx context.Context, limit int) ([]Job, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := s.pool.Query(ctx, `
		SELECT
			id::text,
			kind,
			payload,
			status,
			attempts,
			max_attempts,
			COALESCE(lease_owner, ''),
			run_at,
			created_at,
			finished_at
		FROM jobs
		ORDER BY created_at DESC
		LIMIT $1
	`, limit)
	if err != nil {
		return nil, fmt.Errorf("list jobs: %w", err)
	}
	defer rows.Close()

	var out []Job
	for rows.Next() {
		var job Job
		if err := rows.Scan(
			&job.ID,
			&job.Kind,
			&job.Payload,
			&job.Status,
			&job.Attempts,
			&job.MaxAttempts,
			&job.LeaseOwner,
			&job.RunAt,
			&job.CreatedAt,
			&job.FinishedAt,
		); err != nil {
			return nil, fmt.Errorf("scan job: %w", err)
		}
		out = append(out, job)
	}
	return out, rows.Err()
}
