package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// FindingDetail is a finding with its latest occurrence and evidence.
type FindingDetail struct {
	ID                     string         `json:"id"`
	RepositoryID           string         `json:"repository_id"`
	RepositoryName         string         `json:"repository_name"`
	Engine                 string         `json:"engine"`
	Fingerprint            string         `json:"fingerprint"`
	Title                  string         `json:"title"`
	Description            string         `json:"description,omitempty"`
	Severity               string         `json:"severity"`
	DetectedSeverity       string         `json:"detected_severity"`
	SeverityAdjusted       bool           `json:"severity_adjusted"`
	SeverityOverrideReason string         `json:"severity_override_reason,omitempty"`
	Status                 string         `json:"status"`
	CWE                    string         `json:"cwe,omitempty"`
	Confidence             float64        `json:"confidence,omitempty"`
	Path                   string         `json:"path,omitempty"`
	StartLine              int            `json:"start_line,omitempty"`
	EndLine                int            `json:"end_line,omitempty"`
	Evidence               map[string]any `json:"evidence,omitempty"`
	FirstSeenAt            time.Time      `json:"first_seen_at"`
	LastSeenAt             time.Time      `json:"last_seen_at"`
	DecisionExpiresAt      *time.Time     `json:"decision_expires_at,omitempty"`
}

// GetFindingDetail returns one finding and its latest occurrence.
func (s *Store) GetFindingDetail(ctx context.Context, id string) (FindingDetail, error) {
	var detail FindingDetail
	var evidence []byte
	err := s.pool.QueryRow(ctx, `
		SELECT
			f.id::text,
			f.repository_id::text,
			r.full_name,
			f.engine,
			f.fingerprint,
			f.title,
			COALESCE(f.description, ''),
			COALESCE(f.severity_override, f.severity) AS severity,
			f.severity AS detected_severity,
			(f.severity_override IS NOT NULL) AS severity_adjusted,
			COALESCE(f.severity_override_reason, ''),
			f.status,
			COALESCE(f.cwe, ''),
			COALESCE(f.confidence, 0),
			COALESCE(o.path, ''),
			COALESCE(o.start_line, 0),
			COALESCE(o.end_line, 0),
			COALESCE(o.evidence, '{}'::jsonb),
			f.first_seen_at,
			f.last_seen_at,
			ra.expires_at
		FROM findings f
		JOIN repositories r ON r.id = f.repository_id
		LEFT JOIN LATERAL (
			SELECT path, start_line, end_line, evidence
			FROM finding_occurrences
			WHERE finding_id = f.id
			ORDER BY created_at DESC
			LIMIT 1
		) o ON true
		LEFT JOIN LATERAL (
			SELECT expires_at
			FROM risk_acceptances
			WHERE finding_id = f.id AND revoked_at IS NULL
			ORDER BY created_at DESC
			LIMIT 1
		) ra ON true
		WHERE f.id = $1
	`, id).Scan(
		&detail.ID,
		&detail.RepositoryID,
		&detail.RepositoryName,
		&detail.Engine,
		&detail.Fingerprint,
		&detail.Title,
		&detail.Description,
		&detail.Severity,
		&detail.DetectedSeverity,
		&detail.SeverityAdjusted,
		&detail.SeverityOverrideReason,
		&detail.Status,
		&detail.CWE,
		&detail.Confidence,
		&detail.Path,
		&detail.StartLine,
		&detail.EndLine,
		&evidence,
		&detail.FirstSeenAt,
		&detail.LastSeenAt,
		&detail.DecisionExpiresAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return FindingDetail{}, fmt.Errorf("finding not found")
	}
	if err != nil {
		return FindingDetail{}, fmt.Errorf("get finding: %w", err)
	}
	if len(evidence) > 0 {
		_ = json.Unmarshal(evidence, &detail.Evidence)
	}
	return detail, nil
}

// UpdateFindingStatus records a triage decision and an immutable audit event.
func (s *Store) UpdateFindingStatus(ctx context.Context, id, status, reason, actor string, expiresAt *time.Time) (FindingDetail, error) {
	if (status == "risk_accepted" || status == "suppressed") && (expiresAt == nil || !expiresAt.After(time.Now().UTC())) {
		return FindingDetail{}, fmt.Errorf("risk acceptance and suppression require a future expiry")
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return FindingDetail{}, fmt.Errorf("begin finding update: %w", err)
	}
	defer tx.Rollback(ctx)

	var organizationID, repositoryID string
	err = tx.QueryRow(ctx, `
		SELECT organization_id::text, repository_id::text
		FROM findings
		WHERE id = $1
		FOR UPDATE
	`, id).Scan(&organizationID, &repositoryID)
	if errors.Is(err, pgx.ErrNoRows) {
		return FindingDetail{}, fmt.Errorf("finding not found")
	}
	if err != nil {
		return FindingDetail{}, fmt.Errorf("lock finding: %w", err)
	}

	if _, err := tx.Exec(ctx, `
		UPDATE findings
		SET status = $2, updated_at = now()
		WHERE id = $1
	`, id, status); err != nil {
		return FindingDetail{}, fmt.Errorf("update finding: %w", err)
	}

	metadata, _ := json.Marshal(map[string]any{
		"status":     status,
		"reason":     reason,
		"expires_at": expiresAt,
	})
	if _, err := tx.Exec(ctx, `
		INSERT INTO audit_events (organization_id, actor, action, target, metadata)
		VALUES ($1, $2, 'finding.status', $3, $4::jsonb)
	`, organizationID, actor, id, string(metadata)); err != nil {
		return FindingDetail{}, fmt.Errorf("record finding audit: %w", err)
	}

	if status == "risk_accepted" || status == "suppressed" {
		if _, err := tx.Exec(ctx, `
			INSERT INTO risk_acceptances (finding_id, actor, reason, expires_at)
			VALUES ($1, $2, $3, $4)
		`, id, actor, reason, expiresAt); err != nil {
			return FindingDetail{}, fmt.Errorf("record risk acceptance: %w", err)
		}
	}

	if err := tx.Commit(ctx); err != nil {
		return FindingDetail{}, fmt.Errorf("commit finding update: %w", err)
	}
	return s.GetFindingDetail(ctx, id)
}

// UpdateFindingSeverity records an operator severity adjustment while keeping
// the detector's original severity intact for audit and future rescanning.
func (s *Store) UpdateFindingSeverity(ctx context.Context, id, severity, reason, actor string) (FindingDetail, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return FindingDetail{}, fmt.Errorf("begin severity update: %w", err)
	}
	defer tx.Rollback(ctx)

	var organizationID string
	err = tx.QueryRow(ctx, `
		SELECT organization_id::text
		FROM findings
		WHERE id = $1
		FOR UPDATE
	`, id).Scan(&organizationID)
	if errors.Is(err, pgx.ErrNoRows) {
		return FindingDetail{}, fmt.Errorf("finding not found")
	}
	if err != nil {
		return FindingDetail{}, fmt.Errorf("lock finding: %w", err)
	}

	reset := severity == "" || severity == "detected"
	if reset {
		_, err = tx.Exec(ctx, `
			UPDATE findings
			SET severity_override = NULL,
				severity_override_reason = NULL,
				severity_override_by = NULL,
				severity_override_at = NULL,
				updated_at = now()
			WHERE id = $1
		`, id)
	} else {
		_, err = tx.Exec(ctx, `
			UPDATE findings
			SET severity_override = $2,
				severity_override_reason = NULLIF($3, ''),
				severity_override_by = $4,
				severity_override_at = now(),
				updated_at = now()
			WHERE id = $1
		`, id, severity, reason, actor)
	}
	if err != nil {
		return FindingDetail{}, fmt.Errorf("update finding severity: %w", err)
	}

	metadata, _ := json.Marshal(map[string]any{
		"severity": severity,
		"reason":   reason,
		"reset":    reset,
	})
	if _, err := tx.Exec(ctx, `
		INSERT INTO audit_events (organization_id, actor, action, target, metadata)
		VALUES ($1, $2, 'finding.severity', $3, $4::jsonb)
	`, organizationID, actor, id, string(metadata)); err != nil {
		return FindingDetail{}, fmt.Errorf("record severity audit: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return FindingDetail{}, fmt.Errorf("commit severity update: %w", err)
	}
	return s.GetFindingDetail(ctx, id)
}

// ExpireRiskAcceptances reopens findings whose latest risk acceptance or
// suppression has passed its expiry. It is safe to call repeatedly.
func (s *Store) ExpireRiskAcceptances(ctx context.Context) (int, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, fmt.Errorf("begin expiry: %w", err)
	}
	defer tx.Rollback(ctx)

	rows, err := tx.Query(ctx, `
		WITH expired AS (
			SELECT f.id, f.organization_id
			FROM findings f
			JOIN LATERAL (
				SELECT expires_at
				FROM risk_acceptances
				WHERE finding_id = f.id AND revoked_at IS NULL
				ORDER BY created_at DESC
				LIMIT 1
			) ra ON true
			WHERE f.status IN ('risk_accepted', 'suppressed')
				AND ra.expires_at IS NOT NULL
				AND ra.expires_at <= now()
		)
		UPDATE findings f
		SET status = 'reopened', updated_at = now()
		FROM expired e
		WHERE f.id = e.id
			AND f.status IN ('risk_accepted', 'suppressed')
		RETURNING f.id::text, e.organization_id::text
	`)
	if err != nil {
		return 0, fmt.Errorf("expire risk acceptances: %w", err)
	}
	type expiredFinding struct {
		id             string
		organizationID string
	}
	var expired []expiredFinding
	for rows.Next() {
		var item expiredFinding
		if err := rows.Scan(&item.id, &item.organizationID); err != nil {
			rows.Close()
			return 0, fmt.Errorf("scan expired finding: %w", err)
		}
		expired = append(expired, item)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, fmt.Errorf("iterate expired findings: %w", err)
	}
	rows.Close()
	for _, item := range expired {
		if _, err := tx.Exec(ctx, `
			INSERT INTO audit_events (organization_id, actor, action, target, metadata)
			VALUES ($1, 'system', 'finding.expired', $2, $3::jsonb)
		`, item.organizationID, item.id, `{"reason":"risk acceptance or suppression expired"}`); err != nil {
			return 0, fmt.Errorf("record expiry audit: %w", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, fmt.Errorf("commit expiry: %w", err)
	}
	return len(expired), nil
}

// AuditEvent is one immutable audit record.
type AuditEvent struct {
	ID        string         `json:"id"`
	Actor     string         `json:"actor"`
	Action    string         `json:"action"`
	Target    string         `json:"target,omitempty"`
	Metadata  map[string]any `json:"metadata,omitempty"`
	CreatedAt time.Time      `json:"created_at"`
}

// ListAuditEvents returns recent audit events.
func (s *Store) ListAuditEvents(ctx context.Context, limit int) ([]AuditEvent, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := s.pool.Query(ctx, `
		SELECT id::text, actor, action, COALESCE(target, ''), metadata, created_at
		FROM audit_events
		ORDER BY created_at DESC
		LIMIT $1
	`, limit)
	if err != nil {
		return nil, fmt.Errorf("list audit events: %w", err)
	}
	defer rows.Close()
	var out []AuditEvent
	for rows.Next() {
		var event AuditEvent
		var metadata []byte
		if err := rows.Scan(&event.ID, &event.Actor, &event.Action, &event.Target, &metadata, &event.CreatedAt); err != nil {
			return nil, fmt.Errorf("scan audit event: %w", err)
		}
		if len(metadata) > 0 {
			_ = json.Unmarshal(metadata, &event.Metadata)
		}
		out = append(out, event)
	}
	return out, rows.Err()
}
