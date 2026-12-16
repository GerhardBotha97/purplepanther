package store

import (
	"context"
	"fmt"
	"time"
)

// PullRequestReviewRecord is written after PurplePanther publishes a PR scan
// comment.
type PullRequestReviewRecord struct {
	OrganizationID     string
	RepositoryID       string
	Number             int
	Title              string
	HTMLURL            string
	Author             string
	HeadRef            string
	BaseRef            string
	HeadRepoFullName   string
	HeadRevision       string
	State              string
	Draft              bool
	CommentID          int64
	CommentURL         string
	CommentBody        string
	ScanRunID          string
	RemediationID      string
	FindingsCount      int
	CriticalCount      int
	HighCount          int
	MediumCount        int
	LowCount           int
	InformationalCount int
	HighestSeverity    string
	Actionable         bool
}

// PullRequestReview is one open/closed pull request with its latest managed
// PurplePanther review comment for the console PRs tab.
type PullRequestReview struct {
	ID                   string    `json:"id"`
	RepositoryID         string    `json:"repository_id"`
	RepositoryName       string    `json:"repository_name"`
	Number               int       `json:"number"`
	Title                string    `json:"title"`
	HTMLURL              string    `json:"html_url"`
	Author               string    `json:"author,omitempty"`
	HeadRef              string    `json:"head_ref,omitempty"`
	BaseRef              string    `json:"base_ref,omitempty"`
	HeadRepoFullName     string    `json:"head_repo_full_name,omitempty"`
	HeadRevision         string    `json:"head_revision,omitempty"`
	State                string    `json:"state"`
	Draft                bool      `json:"draft"`
	CommentID            int64     `json:"comment_id,omitempty"`
	CommentURL           string    `json:"comment_url,omitempty"`
	FindingsCount        int       `json:"findings_count"`
	CriticalCount        int       `json:"critical_count"`
	HighCount            int       `json:"high_count"`
	MediumCount          int       `json:"medium_count"`
	LowCount             int       `json:"low_count"`
	InformationalCount   int       `json:"informational_count"`
	HighestSeverity      string    `json:"highest_severity,omitempty"`
	Actionable           bool      `json:"actionable"`
	RemediationID        string    `json:"remediation_id,omitempty"`
	RemediationStatus    string    `json:"remediation_status,omitempty"`
	FixPullRequestNumber int       `json:"fix_pull_request_number,omitempty"`
	FixPullRequestURL    string    `json:"fix_pull_request_url,omitempty"`
	LastScannedAt        time.Time `json:"last_scanned_at"`
	CreatedAt            time.Time `json:"created_at"`
	UpdatedAt            time.Time `json:"updated_at"`
}

// UpsertPullRequestReview records the latest review comment and metadata for a
// pull request revision.
func (s *Store) UpsertPullRequestReview(ctx context.Context, record PullRequestReviewRecord) error {
	if record.State == "" {
		record.State = "open"
	}
	_, err := s.pool.Exec(ctx, `
		INSERT INTO pull_request_reviews (
			organization_id, repository_id, pull_request_number, title, html_url, author,
			head_ref, base_ref, head_repo_full_name, head_revision, state, draft,
			comment_id, comment_url, comment_body, scan_run_id, remediation_id,
			findings_count, critical_count, high_count, medium_count, low_count,
			informational_count, highest_severity, actionable, last_scanned_at
		)
		VALUES (
			$1, $2, $3, $4, $5, $6,
			$7, $8, $9, $10, $11, $12,
			NULLIF($13::bigint, 0), NULLIF($14, ''), $15, NULLIF($16, '')::uuid, NULLIF($17, '')::uuid,
			$18, $19, $20, $21, $22,
			$23, $24, $25, now()
		)
		ON CONFLICT (repository_id, pull_request_number) DO UPDATE
		SET title = COALESCE(NULLIF(EXCLUDED.title, ''), pull_request_reviews.title),
			html_url = COALESCE(NULLIF(EXCLUDED.html_url, ''), pull_request_reviews.html_url),
			author = COALESCE(NULLIF(EXCLUDED.author, ''), pull_request_reviews.author),
			head_ref = COALESCE(NULLIF(EXCLUDED.head_ref, ''), pull_request_reviews.head_ref),
			base_ref = COALESCE(NULLIF(EXCLUDED.base_ref, ''), pull_request_reviews.base_ref),
			head_repo_full_name = COALESCE(NULLIF(EXCLUDED.head_repo_full_name, ''), pull_request_reviews.head_repo_full_name),
			head_revision = COALESCE(NULLIF(EXCLUDED.head_revision, ''), pull_request_reviews.head_revision),
			state = EXCLUDED.state,
			draft = EXCLUDED.draft,
			comment_id = COALESCE(EXCLUDED.comment_id, pull_request_reviews.comment_id),
			comment_url = COALESCE(NULLIF(EXCLUDED.comment_url, ''), pull_request_reviews.comment_url),
			comment_body = COALESCE(NULLIF(EXCLUDED.comment_body, ''), pull_request_reviews.comment_body),
			scan_run_id = COALESCE(EXCLUDED.scan_run_id, pull_request_reviews.scan_run_id),
			remediation_id = EXCLUDED.remediation_id,
			findings_count = EXCLUDED.findings_count,
			critical_count = EXCLUDED.critical_count,
			high_count = EXCLUDED.high_count,
			medium_count = EXCLUDED.medium_count,
			low_count = EXCLUDED.low_count,
			informational_count = EXCLUDED.informational_count,
			highest_severity = EXCLUDED.highest_severity,
			actionable = EXCLUDED.actionable,
			last_scanned_at = now(),
			updated_at = now()
	`,
		record.OrganizationID, record.RepositoryID, record.Number, record.Title, record.HTMLURL, record.Author,
		record.HeadRef, record.BaseRef, record.HeadRepoFullName, record.HeadRevision, record.State, record.Draft,
		record.CommentID, record.CommentURL, record.CommentBody, record.ScanRunID, record.RemediationID,
		record.FindingsCount, record.CriticalCount, record.HighCount, record.MediumCount, record.LowCount,
		record.InformationalCount, record.HighestSeverity, record.Actionable,
	)
	if err != nil {
		return fmt.Errorf("upsert pull request review: %w", err)
	}
	return nil
}

// UpdatePullRequestReviewComment refreshes the comment link/body after a
// remediation updates the managed comment.
func (s *Store) UpdatePullRequestReviewComment(ctx context.Context, repositoryID string, number int, commentID int64, commentURL, body string) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE pull_request_reviews
		SET comment_id = $3,
			comment_url = NULLIF($4, ''),
			comment_body = NULLIF($5, ''),
			updated_at = now()
		WHERE repository_id = $1 AND pull_request_number = $2
	`, repositoryID, number, commentID, commentURL, body)
	if err != nil {
		return fmt.Errorf("update pull request review comment: %w", err)
	}
	return nil
}

// UpdatePullRequestReviewState marks reviews closed or merged from a
// pull_request webhook, keyed by GitHub's repository ID.
func (s *Store) UpdatePullRequestReviewState(ctx context.Context, githubRepositoryID int64, number int, state string) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE pull_request_reviews pr
		SET state = $3, updated_at = now()
		FROM repositories r
		WHERE pr.repository_id = r.id
			AND r.github_id = $1
			AND pr.pull_request_number = $2
	`, githubRepositoryID, number, state)
	if err != nil {
		return fmt.Errorf("update pull request review state: %w", err)
	}
	return nil
}

// ListPullRequestReviews returns reviewed pull requests for the console.
func (s *Store) ListPullRequestReviews(ctx context.Context, limit, offset int, state string, allowedRepositories []string, repositoryID string) ([]PullRequestReview, int, error) {
	if limit <= 0 || limit > 200 {
		limit = 100
	}
	if offset < 0 {
		offset = 0
	}
	if state == "" {
		state = "open"
	}
	var total int
	if err := s.pool.QueryRow(ctx, `
		SELECT count(*)
		FROM pull_request_reviews pr
		WHERE ($1::text[] IS NULL OR pr.repository_id::text = ANY($1))
			AND ($2 = '' OR pr.repository_id::text = $2)
			AND ($3 = 'all' OR pr.state = $3)
	`, allowedRepositories, repositoryID, state).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count pull request reviews: %w", err)
	}
	rows, err := s.pool.Query(ctx, `
		SELECT
			pr.id::text,
			pr.repository_id::text,
			r.full_name,
			pr.pull_request_number,
			pr.title,
			pr.html_url,
			pr.author,
			pr.head_ref,
			pr.base_ref,
			pr.head_repo_full_name,
			pr.head_revision,
			pr.state,
			pr.draft,
			COALESCE(pr.comment_id, 0),
			pr.comment_url,
			pr.findings_count,
			pr.critical_count,
			pr.high_count,
			pr.medium_count,
			pr.low_count,
			pr.informational_count,
			pr.highest_severity,
			pr.actionable,
			COALESCE(pr.remediation_id::text, ''),
			COALESCE(rm.status, ''),
			COALESCE(rm.fix_pull_request_number, 0),
			COALESCE(rm.fix_pull_request_url, ''),
			pr.last_scanned_at,
			pr.created_at,
			pr.updated_at
		FROM pull_request_reviews pr
		JOIN repositories r ON r.id = pr.repository_id
		LEFT JOIN remediations rm ON rm.id = pr.remediation_id
		WHERE ($3::text[] IS NULL OR pr.repository_id::text = ANY($3))
			AND ($4 = '' OR pr.repository_id::text = $4)
			AND ($5 = 'all' OR pr.state = $5)
		ORDER BY pr.last_scanned_at DESC, pr.updated_at DESC
		LIMIT $1 OFFSET $2
	`, limit, offset, allowedRepositories, repositoryID, state)
	if err != nil {
		return nil, 0, fmt.Errorf("list pull request reviews: %w", err)
	}
	defer rows.Close()

	var out []PullRequestReview
	for rows.Next() {
		var pr PullRequestReview
		if err := rows.Scan(
			&pr.ID,
			&pr.RepositoryID,
			&pr.RepositoryName,
			&pr.Number,
			&pr.Title,
			&pr.HTMLURL,
			&pr.Author,
			&pr.HeadRef,
			&pr.BaseRef,
			&pr.HeadRepoFullName,
			&pr.HeadRevision,
			&pr.State,
			&pr.Draft,
			&pr.CommentID,
			&pr.CommentURL,
			&pr.FindingsCount,
			&pr.CriticalCount,
			&pr.HighCount,
			&pr.MediumCount,
			&pr.LowCount,
			&pr.InformationalCount,
			&pr.HighestSeverity,
			&pr.Actionable,
			&pr.RemediationID,
			&pr.RemediationStatus,
			&pr.FixPullRequestNumber,
			&pr.FixPullRequestURL,
			&pr.LastScannedAt,
			&pr.CreatedAt,
			&pr.UpdatedAt,
		); err != nil {
			return nil, 0, fmt.Errorf("scan pull request review: %w", err)
		}
		out = append(out, pr)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	if out == nil {
		out = []PullRequestReview{}
	}
	return out, total, nil
}
