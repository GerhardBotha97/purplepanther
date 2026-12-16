package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/purplepanther/purplepanther/internal/verify"
)

// RemediationItem describes how one finding is handled by a remediation.
type RemediationItem struct {
	ID        string `json:"id"`
	FindingID string `json:"finding_id,omitempty"`
	Engine    string `json:"engine"`
	Title     string `json:"title"`
	Severity  string `json:"severity"`
	Path      string `json:"path,omitempty"`
	StartLine int    `json:"start_line,omitempty"`
	Status    string `json:"status"`
	Detail    string `json:"detail,omitempty"`
	CreatedAt string `json:"created_at,omitempty"`
	UpdatedAt string `json:"updated_at,omitempty"`
}

// Remediation is a recorded Fix now offer and its execution state.
type Remediation struct {
	ID                   string            `json:"id"`
	OrganizationID       string            `json:"organization_id"`
	RepositoryID         string            `json:"repository_id"`
	RepositoryName       string            `json:"repository_name"`
	ScanRunID            string            `json:"scan_run_id,omitempty"`
	PullRequestNumber    int               `json:"pull_request_number,omitempty"`
	HeadRevision         string            `json:"head_revision,omitempty"`
	BaseRevision         string            `json:"base_revision,omitempty"`
	HeadRef              string            `json:"head_ref,omitempty"`
	BaseRef              string            `json:"base_ref,omitempty"`
	HeadRepoOwner        string            `json:"head_repo_owner,omitempty"`
	HeadRepoName         string            `json:"head_repo_name,omitempty"`
	HeadRepoFullName     string            `json:"head_repo_full_name,omitempty"`
	Trigger              string            `json:"trigger"`
	Status               string            `json:"status"`
	RequestedBy          string            `json:"requested_by,omitempty"`
	FindingsCount        int               `json:"findings_count"`
	FixedCount           int               `json:"fixed_count"`
	ManualCount          int               `json:"manual_count"`
	CommentID            int64             `json:"comment_id,omitempty"`
	CommentURL           string            `json:"comment_url,omitempty"`
	CommentBody          string            `json:"comment_body,omitempty"`
	FixPullRequestNumber int               `json:"fix_pull_request_number,omitempty"`
	FixPullRequestURL    string            `json:"fix_pull_request_url,omitempty"`
	BranchName           string            `json:"branch_name,omitempty"`
	Summary              string            `json:"summary,omitempty"`
	Error                string            `json:"error,omitempty"`
	CreatedAt            time.Time         `json:"created_at"`
	RequestedAt          *time.Time        `json:"requested_at,omitempty"`
	StartedAt            *time.Time        `json:"started_at,omitempty"`
	FinishedAt           *time.Time        `json:"finished_at,omitempty"`
	UpdatedAt            time.Time         `json:"updated_at"`
	Items                []RemediationItem `json:"items"`
	Verification         *verify.Run       `json:"verification,omitempty"`
}

// ScanRunFinding is a finding occurrence produced by a single scan run.
type ScanRunFinding struct {
	ID          string         `json:"id"`
	Engine      string         `json:"engine"`
	Fingerprint string         `json:"fingerprint"`
	Title       string         `json:"title"`
	Description string         `json:"description,omitempty"`
	Severity    string         `json:"severity"`
	CWE         string         `json:"cwe,omitempty"`
	Confidence  float64        `json:"confidence,omitempty"`
	Path        string         `json:"path,omitempty"`
	StartLine   int            `json:"start_line,omitempty"`
	EndLine     int            `json:"end_line,omitempty"`
	Evidence    map[string]any `json:"evidence,omitempty"`
}

// RemediationOfferInput creates or refreshes the Fix now offer for a scanned
// pull request revision.
type RemediationOfferInput struct {
	OrganizationID    string
	RepositoryID      string
	ScanRunID         string
	PullRequestNumber int
	HeadRevision      string
	BaseRevision      string
	HeadRef           string
	BaseRef           string
	HeadRepoOwner     string
	HeadRepoName      string
	HeadRepoFullName  string
	Summary           string
	Items             []RemediationItem
}

// RemediationItemUpdate records one item's execution outcome.
type RemediationItemUpdate struct {
	ID     string
	Status string
	Detail string
}

// ListScanRunFindings returns the findings recorded by one scan run, with the
// occurrence path, line, and evidence for that revision.
func (s *Store) ListScanRunFindings(ctx context.Context, scanRunID string) ([]ScanRunFinding, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT
			f.id::text,
			f.engine,
			f.fingerprint,
			f.title,
			COALESCE(f.description, ''),
			COALESCE(f.severity_override, f.severity),
			COALESCE(f.cwe, ''),
			COALESCE(f.confidence, 0),
			COALESCE(o.path, ''),
			COALESCE(o.start_line, 0),
			COALESCE(o.end_line, 0),
			COALESCE(o.evidence, '{}'::jsonb)
		FROM finding_occurrences o
		JOIN scan_runs sr ON sr.id = o.scan_run_id
		JOIN findings f ON f.id = o.finding_id AND f.repository_id = sr.repository_id
		WHERE o.scan_run_id = $1
		ORDER BY f.engine, f.title, o.path, o.start_line, f.id
	`, scanRunID)
	if err != nil {
		return nil, fmt.Errorf("list scan run findings: %w", err)
	}
	defer rows.Close()

	var out []ScanRunFinding
	for rows.Next() {
		var finding ScanRunFinding
		var evidence []byte
		if err := rows.Scan(
			&finding.ID,
			&finding.Engine,
			&finding.Fingerprint,
			&finding.Title,
			&finding.Description,
			&finding.Severity,
			&finding.CWE,
			&finding.Confidence,
			&finding.Path,
			&finding.StartLine,
			&finding.EndLine,
			&evidence,
		); err != nil {
			return nil, fmt.Errorf("scan scan run finding: %w", err)
		}
		if len(evidence) > 0 {
			_ = json.Unmarshal(evidence, &finding.Evidence)
		}
		out = append(out, finding)
	}
	return out, rows.Err()
}

// UpsertRemediationOffer records the Fix now offer for a pull request revision.
// Re-running the same revision refreshes the offer; a newer revision supersedes
// older unrequested offers for the same pull request.
func (s *Store) UpsertRemediationOffer(ctx context.Context, input RemediationOfferInput) (Remediation, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return Remediation{}, fmt.Errorf("begin remediation offer: %w", err)
	}
	defer tx.Rollback(ctx)

	var id, existingStatus string
	err = tx.QueryRow(ctx, `
		SELECT id::text, status
		FROM remediations
		WHERE repository_id = $1
			AND pull_request_number = $2
			AND COALESCE(head_revision, '') = $3
			AND status IN ('offered', 'queued', 'running', 'succeeded', 'partial', 'manual_required', 'failed')
		ORDER BY created_at DESC
		LIMIT 1
		FOR UPDATE
	`, input.RepositoryID, input.PullRequestNumber, input.HeadRevision).Scan(&id, &existingStatus)
	existing := err == nil
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return Remediation{}, fmt.Errorf("find remediation offer: %w", err)
	}

	if existing && existingStatus == "offered" {
		if _, err := tx.Exec(ctx, `
			UPDATE remediations
			SET scan_run_id = NULLIF($2, '')::uuid,
				base_revision = NULLIF($3, ''),
				head_ref = NULLIF($4, ''),
				base_ref = NULLIF($5, ''),
				head_repo_owner = NULLIF($6, ''),
				head_repo_name = NULLIF($7, ''),
				head_repo_full_name = NULLIF($8, ''),
				findings_count = $9,
				summary = NULLIF($10, ''),
				updated_at = now()
			WHERE id = $1
		`, id, input.ScanRunID, input.BaseRevision, input.HeadRef, input.BaseRef,
			input.HeadRepoOwner, input.HeadRepoName, input.HeadRepoFullName,
			len(input.Items), input.Summary); err != nil {
			return Remediation{}, fmt.Errorf("refresh remediation offer: %w", err)
		}
		if _, err := tx.Exec(ctx, `DELETE FROM remediation_items WHERE remediation_id = $1`, id); err != nil {
			return Remediation{}, fmt.Errorf("refresh remediation items: %w", err)
		}
	} else if !existing {
		err = tx.QueryRow(ctx, `
			INSERT INTO remediations (
				organization_id, repository_id, scan_run_id, pull_request_number,
				head_revision, base_revision, head_ref, base_ref,
				head_repo_owner, head_repo_name, head_repo_full_name,
				trigger, status, findings_count, summary
			)
			VALUES ($1, $2, NULLIF($3, '')::uuid, $4, NULLIF($5, ''), NULLIF($6, ''), NULLIF($7, ''), NULLIF($8, ''),
				NULLIF($9, ''), NULLIF($10, ''), NULLIF($11, ''),
				'pull_request_comment', 'offered', $12, NULLIF($13, ''))
			RETURNING id::text
		`, input.OrganizationID, input.RepositoryID, input.ScanRunID, input.PullRequestNumber,
			input.HeadRevision, input.BaseRevision, input.HeadRef, input.BaseRef,
			input.HeadRepoOwner, input.HeadRepoName, input.HeadRepoFullName,
			len(input.Items), input.Summary).Scan(&id)
		if err != nil {
			return Remediation{}, fmt.Errorf("create remediation offer: %w", err)
		}
	}

	if !existing || existingStatus == "offered" {
		for _, item := range input.Items {
			var findingID any
			if item.FindingID != "" {
				findingID = item.FindingID
			}
			if _, err := tx.Exec(ctx, `
				INSERT INTO remediation_items (
					remediation_id, finding_id, engine, title, severity, path, start_line, status, detail
				)
				VALUES ($1, $2::uuid, $3, $4, $5, NULLIF($6, ''), NULLIF($7, 0), $8, NULLIF($9, ''))
			`, id, findingID, item.Engine, item.Title, item.Severity, item.Path, item.StartLine, item.Status, item.Detail); err != nil {
				return Remediation{}, fmt.Errorf("insert remediation item: %w", err)
			}
		}
	}

	if _, err := tx.Exec(ctx, `
		UPDATE remediations
		SET status = 'cancelled',
			summary = 'Superseded by a newer pull request revision',
			finished_at = now(),
			updated_at = now()
		WHERE repository_id = $1
			AND pull_request_number = $2
			AND COALESCE(head_revision, '') <> $3
			AND status = 'offered'
	`, input.RepositoryID, input.PullRequestNumber, input.HeadRevision); err != nil {
		return Remediation{}, fmt.Errorf("supersede previous remediation offers: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return Remediation{}, fmt.Errorf("commit remediation offer: %w", err)
	}
	return s.GetRemediation(ctx, id)
}

// UpdateRemediationComment records the published GitHub comment.
func (s *Store) UpdateRemediationComment(ctx context.Context, id string, commentID int64, commentURL, body string) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE remediations
		SET comment_id = $2,
			comment_url = NULLIF($3, ''),
			comment_body = NULLIF($4, ''),
			updated_at = now()
		WHERE id = $1
	`, id, commentID, commentURL, body)
	if err != nil {
		return fmt.Errorf("update remediation comment: %w", err)
	}
	return nil
}

// GetRemediation returns one remediation and its items.
func (s *Store) GetRemediation(ctx context.Context, id string) (Remediation, error) {
	var r Remediation
	err := s.pool.QueryRow(ctx, `
		SELECT
			rm.id::text,
			rm.organization_id::text,
			rm.repository_id::text,
			r.full_name,
			COALESCE(rm.scan_run_id::text, ''),
			COALESCE(rm.pull_request_number, 0),
			COALESCE(rm.head_revision, ''),
			COALESCE(rm.base_revision, ''),
			COALESCE(rm.head_ref, ''),
			COALESCE(rm.base_ref, ''),
			COALESCE(rm.head_repo_owner, ''),
			COALESCE(rm.head_repo_name, ''),
			COALESCE(rm.head_repo_full_name, ''),
			rm.trigger,
			rm.status,
			COALESCE(rm.requested_by, ''),
			rm.findings_count,
			rm.fixed_count,
			rm.manual_count,
			COALESCE(rm.comment_id, 0),
			COALESCE(rm.comment_url, ''),
			COALESCE(rm.comment_body, ''),
			COALESCE(rm.fix_pull_request_number, 0),
			COALESCE(rm.fix_pull_request_url, ''),
			COALESCE(rm.branch_name, ''),
			COALESCE(rm.summary, ''),
			COALESCE(rm.error, ''),
			rm.created_at,
			rm.requested_at,
			rm.started_at,
			rm.finished_at,
			rm.updated_at
		FROM remediations rm
		JOIN repositories r ON r.id = rm.repository_id
		WHERE rm.id = $1
	`, id).Scan(
		&r.ID,
		&r.OrganizationID,
		&r.RepositoryID,
		&r.RepositoryName,
		&r.ScanRunID,
		&r.PullRequestNumber,
		&r.HeadRevision,
		&r.BaseRevision,
		&r.HeadRef,
		&r.BaseRef,
		&r.HeadRepoOwner,
		&r.HeadRepoName,
		&r.HeadRepoFullName,
		&r.Trigger,
		&r.Status,
		&r.RequestedBy,
		&r.FindingsCount,
		&r.FixedCount,
		&r.ManualCount,
		&r.CommentID,
		&r.CommentURL,
		&r.CommentBody,
		&r.FixPullRequestNumber,
		&r.FixPullRequestURL,
		&r.BranchName,
		&r.Summary,
		&r.Error,
		&r.CreatedAt,
		&r.RequestedAt,
		&r.StartedAt,
		&r.FinishedAt,
		&r.UpdatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return Remediation{}, fmt.Errorf("remediation not found")
	}
	if err != nil {
		return Remediation{}, fmt.Errorf("get remediation: %w", err)
	}
	items, err := s.listRemediationItems(ctx, r.ID)
	if err != nil {
		return Remediation{}, err
	}
	r.Items = items
	verification, err := s.latestVerificationRun(ctx, r.ID)
	if err != nil {
		return Remediation{}, err
	}
	r.Verification = verification
	return r, nil
}

func (s *Store) listRemediationItems(ctx context.Context, remediationID string) ([]RemediationItem, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT
			id::text,
			COALESCE(finding_id::text, ''),
			engine,
			title,
			severity,
			COALESCE(path, ''),
			COALESCE(start_line, 0),
			status,
			COALESCE(detail, ''),
			created_at,
			updated_at
		FROM remediation_items
		WHERE remediation_id = $1
		ORDER BY created_at, id
	`, remediationID)
	if err != nil {
		return nil, fmt.Errorf("list remediation items: %w", err)
	}
	defer rows.Close()

	var out []RemediationItem
	for rows.Next() {
		var item RemediationItem
		var createdAt, updatedAt time.Time
		if err := rows.Scan(
			&item.ID,
			&item.FindingID,
			&item.Engine,
			&item.Title,
			&item.Severity,
			&item.Path,
			&item.StartLine,
			&item.Status,
			&item.Detail,
			&createdAt,
			&updatedAt,
		); err != nil {
			return nil, fmt.Errorf("scan remediation item: %w", err)
		}
		item.CreatedAt = createdAt.Format(time.RFC3339)
		item.UpdatedAt = updatedAt.Format(time.RFC3339)
		out = append(out, item)
	}
	if out == nil {
		out = []RemediationItem{}
	}
	return out, rows.Err()
}

// ListRemediations returns recent remediation records for the console.
func (s *Store) ListRemediations(ctx context.Context, limit, offset int, allowedRepositories []string, repositoryID string) ([]Remediation, int, error) {
	if limit <= 0 || limit > 200 {
		limit = 100
	}
	if offset < 0 {
		offset = 0
	}
	var total int
	if err := s.pool.QueryRow(ctx, `
		SELECT count(*)
		FROM remediations rm
		WHERE ($1::text[] IS NULL OR rm.repository_id::text = ANY($1))
			AND ($2 = '' OR rm.repository_id::text = $2)
	`, allowedRepositories, repositoryID).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count remediations: %w", err)
	}
	rows, err := s.pool.Query(ctx, `
		SELECT
			rm.id::text,
			rm.organization_id::text,
			rm.repository_id::text,
			r.full_name,
			COALESCE(rm.scan_run_id::text, ''),
			COALESCE(rm.pull_request_number, 0),
			COALESCE(rm.head_revision, ''),
			COALESCE(rm.base_revision, ''),
			COALESCE(rm.head_ref, ''),
			COALESCE(rm.base_ref, ''),
			COALESCE(rm.head_repo_owner, ''),
			COALESCE(rm.head_repo_name, ''),
			COALESCE(rm.head_repo_full_name, ''),
			rm.trigger,
			rm.status,
			COALESCE(rm.requested_by, ''),
			rm.findings_count,
			rm.fixed_count,
			rm.manual_count,
			COALESCE(rm.comment_id, 0),
			COALESCE(rm.comment_url, ''),
			COALESCE(rm.comment_body, ''),
			COALESCE(rm.fix_pull_request_number, 0),
			COALESCE(rm.fix_pull_request_url, ''),
			COALESCE(rm.branch_name, ''),
			COALESCE(rm.summary, ''),
			COALESCE(rm.error, ''),
			rm.created_at,
			rm.requested_at,
			rm.started_at,
			rm.finished_at,
			rm.updated_at
		FROM remediations rm
		JOIN repositories r ON r.id = rm.repository_id
		WHERE ($3::text[] IS NULL OR rm.repository_id::text = ANY($3))
			AND ($4 = '' OR rm.repository_id::text = $4)
		ORDER BY rm.created_at DESC
		LIMIT $1 OFFSET $2
	`, limit, offset, allowedRepositories, repositoryID)
	if err != nil {
		return nil, 0, fmt.Errorf("list remediations: %w", err)
	}
	defer rows.Close()

	var out []Remediation
	for rows.Next() {
		var r Remediation
		if err := rows.Scan(
			&r.ID,
			&r.OrganizationID,
			&r.RepositoryID,
			&r.RepositoryName,
			&r.ScanRunID,
			&r.PullRequestNumber,
			&r.HeadRevision,
			&r.BaseRevision,
			&r.HeadRef,
			&r.BaseRef,
			&r.HeadRepoOwner,
			&r.HeadRepoName,
			&r.HeadRepoFullName,
			&r.Trigger,
			&r.Status,
			&r.RequestedBy,
			&r.FindingsCount,
			&r.FixedCount,
			&r.ManualCount,
			&r.CommentID,
			&r.CommentURL,
			&r.CommentBody,
			&r.FixPullRequestNumber,
			&r.FixPullRequestURL,
			&r.BranchName,
			&r.Summary,
			&r.Error,
			&r.CreatedAt,
			&r.RequestedAt,
			&r.StartedAt,
			&r.FinishedAt,
			&r.UpdatedAt,
		); err != nil {
			return nil, 0, fmt.Errorf("scan remediation: %w", err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	rows.Close()
	for i := range out {
		items, err := s.listRemediationItems(ctx, out[i].ID)
		if err != nil {
			return nil, 0, err
		}
		out[i].Items = items
		verification, err := s.latestVerificationRun(ctx, out[i].ID)
		if err != nil {
			return nil, 0, err
		}
		out[i].Verification = verification
	}
	if out == nil {
		out = []Remediation{}
	}
	return out, total, nil
}

// RequestRemediation transitions an offered remediation to queued. It returns
// changed=false when the remediation was already requested.
func (s *Store) RequestRemediation(ctx context.Context, id, actor string) (Remediation, bool, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return Remediation{}, false, fmt.Errorf("begin remediation request: %w", err)
	}
	defer tx.Rollback(ctx)

	var status, organizationID string
	err = tx.QueryRow(ctx, `
		SELECT status, organization_id::text
		FROM remediations
		WHERE id = $1
		FOR UPDATE
	`, id).Scan(&status, &organizationID)
	if errors.Is(err, pgx.ErrNoRows) {
		return Remediation{}, false, fmt.Errorf("remediation not found")
	}
	if err != nil {
		return Remediation{}, false, fmt.Errorf("lock remediation: %w", err)
	}
	if status != "offered" && status != "failed" {
		if err := tx.Commit(ctx); err != nil {
			return Remediation{}, false, fmt.Errorf("commit remediation request: %w", err)
		}
		r, err := s.GetRemediation(ctx, id)
		return r, false, err
	}
	if _, err := tx.Exec(ctx, `
		UPDATE remediations
		SET status = 'queued',
			requested_by = $2,
			requested_at = now(),
			started_at = NULL,
			finished_at = NULL,
			error = NULL,
			updated_at = now()
		WHERE id = $1
	`, id, actor); err != nil {
		return Remediation{}, false, fmt.Errorf("queue remediation: %w", err)
	}
	metadata, _ := json.Marshal(map[string]any{
		"previous_status": status,
		"requested_by":    actor,
	})
	if _, err := tx.Exec(ctx, `
		INSERT INTO audit_events (organization_id, actor, action, target, metadata)
		VALUES ($1, $2, 'remediation.requested', $3, $4::jsonb)
	`, organizationID, actor, id, string(metadata)); err != nil {
		return Remediation{}, false, fmt.Errorf("record remediation request audit: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return Remediation{}, false, fmt.Errorf("commit remediation request: %w", err)
	}
	r, err := s.GetRemediation(ctx, id)
	return r, true, err
}

// CancelOfferedRemediations cancels unrequested Fix now offers for a pull
// request when a newer revision no longer has medium-or-higher findings.
func (s *Store) CancelOfferedRemediations(ctx context.Context, repositoryID string, pullRequestNumber int, summary string) error {
	if strings.TrimSpace(summary) == "" {
		summary = "Superseded because the latest revision has no medium-or-higher findings"
	}
	_, err := s.pool.Exec(ctx, `
		UPDATE remediations
		SET status = 'cancelled',
			summary = $3,
			finished_at = now(),
			updated_at = now()
		WHERE repository_id = $1
			AND pull_request_number = $2
			AND status = 'offered'
	`, repositoryID, pullRequestNumber, summary)
	if err != nil {
		return fmt.Errorf("cancel offered remediations: %w", err)
	}
	return nil
}

// RevertRemediationRequest returns a queued remediation to offered when the
// worker job could not be enqueued.
func (s *Store) RevertRemediationRequest(ctx context.Context, id string) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE remediations
		SET status = 'offered',
			requested_by = NULL,
			requested_at = NULL,
			updated_at = now()
		WHERE id = $1 AND status = 'queued'
	`, id)
	if err != nil {
		return fmt.Errorf("revert remediation request: %w", err)
	}
	return nil
}

// StartRemediation marks a queued remediation as running.
func (s *Store) StartRemediation(ctx context.Context, id string) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE remediations
		SET status = 'running',
			started_at = COALESCE(started_at, now()),
			finished_at = NULL,
			error = NULL,
			updated_at = now()
		WHERE id = $1
	`, id)
	if err != nil {
		return fmt.Errorf("start remediation: %w", err)
	}
	return nil
}

// CompleteRemediation stores the final remediation state and item outcomes.
func (s *Store) CompleteRemediation(ctx context.Context, id, status, summary, branchName string, fixPRNumber int, fixPRURL, errMessage string, fixedCount, manualCount int, items []RemediationItemUpdate) (Remediation, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return Remediation{}, fmt.Errorf("begin remediation completion: %w", err)
	}
	defer tx.Rollback(ctx)

	var organizationID string
	if err := tx.QueryRow(ctx, `SELECT organization_id::text FROM remediations WHERE id = $1 FOR UPDATE`, id).Scan(&organizationID); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Remediation{}, fmt.Errorf("remediation not found")
		}
		return Remediation{}, fmt.Errorf("lock remediation: %w", err)
	}
	if _, err := tx.Exec(ctx, `
		UPDATE remediations
		SET status = $2,
			summary = COALESCE(NULLIF($3, ''), summary),
			branch_name = NULLIF($4, ''),
			fix_pull_request_number = NULLIF($5, 0),
			fix_pull_request_url = NULLIF($6, ''),
			error = NULLIF($7, ''),
			fixed_count = $8,
			manual_count = $9,
			finished_at = now(),
			updated_at = now()
		WHERE id = $1
	`, id, status, summary, branchName, fixPRNumber, fixPRURL, errMessage, fixedCount, manualCount); err != nil {
		return Remediation{}, fmt.Errorf("complete remediation: %w", err)
	}
	for _, item := range items {
		if _, err := tx.Exec(ctx, `
			UPDATE remediation_items
			SET status = $3,
				detail = NULLIF($4, ''),
				updated_at = now()
			WHERE id = $1 AND remediation_id = $2
		`, item.ID, id, item.Status, item.Detail); err != nil {
			return Remediation{}, fmt.Errorf("update remediation item: %w", err)
		}
	}
	metadata, _ := json.Marshal(map[string]any{
		"status":               status,
		"fixed_count":          fixedCount,
		"manual_count":         manualCount,
		"fix_pull_request_url": fixPRURL,
		"error":                errMessage,
	})
	action := "remediation.completed"
	if status == "failed" {
		action = "remediation.failed"
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO audit_events (organization_id, actor, action, target, metadata)
		VALUES ($1, 'worker', $2, $3, $4::jsonb)
	`, organizationID, action, id, string(metadata)); err != nil {
		return Remediation{}, fmt.Errorf("record remediation audit: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return Remediation{}, fmt.Errorf("commit remediation completion: %w", err)
	}
	return s.GetRemediation(ctx, id)
}
