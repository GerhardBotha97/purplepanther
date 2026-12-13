package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// ReviewGuidance is operator-supplied instructions for AI review. A row with an
// empty RepositoryID applies to the whole organization; a row with a repository
// ID adds repository-specific overrides.
type ReviewGuidance struct {
	ID                 string    `json:"id,omitempty"`
	OrganizationID     string    `json:"-"`
	RepositoryID       string    `json:"repository_id,omitempty"`
	ReviewFocus        string    `json:"review_focus"`
	ReviewInstructions string    `json:"review_instructions"`
	IgnoreInstructions string    `json:"ignore_instructions"`
	IgnoredPaths       []string  `json:"ignored_paths"`
	UpdatedBy          string    `json:"updated_by,omitempty"`
	UpdatedAt          time.Time `json:"updated_at,omitempty"`
}

// Review focus values.
const (
	ReviewFocusSecurity = "security"
	ReviewFocusQuality  = "quality"
	ReviewFocusCustom   = "custom"
)

// NormalizeReviewFocus returns a supported focus, or an empty string when the
// value is not recognized. An empty focus means "inherit" for repository rows
// and "security" for organization rows.
func NormalizeReviewFocus(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", "inherit":
		return ""
	case ReviewFocusSecurity, "security_only", "sast":
		return ReviewFocusSecurity
	case ReviewFocusQuality, "security_quality", "quality_and_security":
		return ReviewFocusQuality
	case ReviewFocusCustom, "custom_review", "operator":
		return ReviewFocusCustom
	default:
		return ""
	}
}

// GetReviewGuidance returns one organization or repository guidance row.
func (s *Store) GetReviewGuidance(ctx context.Context, organizationID, repositoryID string) (ReviewGuidance, error) {
	var out ReviewGuidance
	var ignored []string
	err := s.pool.QueryRow(ctx, `
		SELECT id::text, organization_id::text, COALESCE(repository_id::text, ''),
			review_focus, review_instructions, ignore_instructions, ignored_paths,
			COALESCE(updated_by, ''), updated_at
		FROM review_guidance
		WHERE organization_id = $1
			AND (($2 = '' AND repository_id IS NULL) OR repository_id = NULLIF($2, '')::uuid)
	`, organizationID, repositoryID).Scan(
		&out.ID,
		&out.OrganizationID,
		&out.RepositoryID,
		&out.ReviewFocus,
		&out.ReviewInstructions,
		&out.IgnoreInstructions,
		&ignored,
		&out.UpdatedBy,
		&out.UpdatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		out.OrganizationID = organizationID
		out.RepositoryID = repositoryID
		out.IgnoredPaths = []string{}
		return out, nil
	}
	if err != nil {
		return ReviewGuidance{}, fmt.Errorf("get review guidance: %w", err)
	}
	out.IgnoredPaths = ignored
	if out.IgnoredPaths == nil {
		out.IgnoredPaths = []string{}
	}
	return out, nil
}

// EffectiveReviewGuidance merges organization defaults with repository
// overrides. Repository review focus replaces the organization focus when set.
func (s *Store) EffectiveReviewGuidance(ctx context.Context, organizationID, repositoryID string) (ReviewGuidance, error) {
	org, err := s.GetReviewGuidance(ctx, organizationID, "")
	if err != nil {
		return ReviewGuidance{}, err
	}
	if repositoryID == "" {
		return MergeReviewGuidance(org, ReviewGuidance{}), nil
	}
	repo, err := s.GetReviewGuidance(ctx, organizationID, repositoryID)
	if err != nil {
		return ReviewGuidance{}, err
	}
	return MergeReviewGuidance(org, repo), nil
}

// MergeReviewGuidance combines organization and repository guidance.
func MergeReviewGuidance(org, repo ReviewGuidance) ReviewGuidance {
	focus := NormalizeReviewFocus(org.ReviewFocus)
	if repoFocus := NormalizeReviewFocus(repo.ReviewFocus); repoFocus != "" {
		focus = repoFocus
	}
	if focus == "" {
		focus = ReviewFocusSecurity
	}
	paths := NormalizeIgnoredPaths(append(append([]string{}, org.IgnoredPaths...), repo.IgnoredPaths...))
	merged := ReviewGuidance{
		OrganizationID:     org.OrganizationID,
		RepositoryID:       repo.RepositoryID,
		ReviewFocus:        focus,
		ReviewInstructions: joinReviewText(org.ReviewInstructions, repo.ReviewInstructions),
		IgnoreInstructions: joinReviewText(org.IgnoreInstructions, repo.IgnoreInstructions),
		IgnoredPaths:       paths,
	}
	if repo.UpdatedAt.After(org.UpdatedAt) {
		merged.UpdatedAt = repo.UpdatedAt
	} else {
		merged.UpdatedAt = org.UpdatedAt
	}
	return merged
}

// UpsertReviewGuidance stores organization or repository guidance.
func (s *Store) UpsertReviewGuidance(ctx context.Context, guidance ReviewGuidance) error {
	if guidance.RepositoryID == "" {
		_, err := s.pool.Exec(ctx, `
			INSERT INTO review_guidance (
				organization_id, repository_id, review_focus, review_instructions,
				ignore_instructions, ignored_paths, updated_by
			)
			VALUES ($1, NULL, $2, $3, $4, $5, NULLIF($6, ''))
			ON CONFLICT (organization_id) WHERE repository_id IS NULL
			DO UPDATE SET
				review_focus = EXCLUDED.review_focus,
				review_instructions = EXCLUDED.review_instructions,
				ignore_instructions = EXCLUDED.ignore_instructions,
				ignored_paths = EXCLUDED.ignored_paths,
				updated_by = EXCLUDED.updated_by,
				updated_at = now()
		`, guidance.OrganizationID, guidance.ReviewFocus, guidance.ReviewInstructions, guidance.IgnoreInstructions, guidance.IgnoredPaths, guidance.UpdatedBy)
		if err != nil {
			return fmt.Errorf("upsert organization review guidance: %w", err)
		}
		return nil
	}
	_, err := s.pool.Exec(ctx, `
		INSERT INTO review_guidance (
			organization_id, repository_id, review_focus, review_instructions,
			ignore_instructions, ignored_paths, updated_by
		)
		VALUES ($1, $2, $3, $4, $5, $6, NULLIF($7, ''))
		ON CONFLICT (organization_id, repository_id) WHERE repository_id IS NOT NULL
		DO UPDATE SET
			review_focus = EXCLUDED.review_focus,
			review_instructions = EXCLUDED.review_instructions,
			ignore_instructions = EXCLUDED.ignore_instructions,
			ignored_paths = EXCLUDED.ignored_paths,
			updated_by = EXCLUDED.updated_by,
			updated_at = now()
	`, guidance.OrganizationID, guidance.RepositoryID, guidance.ReviewFocus, guidance.ReviewInstructions, guidance.IgnoreInstructions, guidance.IgnoredPaths, guidance.UpdatedBy)
	if err != nil {
		return fmt.Errorf("upsert repository review guidance: %w", err)
	}
	return nil
}

// NormalizeIgnoredPaths trims, removes empty entries, and de-duplicates paths.
func NormalizeIgnoredPaths(paths []string) []string {
	seen := make(map[string]bool, len(paths))
	out := make([]string, 0, len(paths))
	for _, value := range paths {
		value = strings.TrimSpace(strings.ReplaceAll(value, "\\", "/"))
		value = strings.TrimPrefix(value, "./")
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		out = append(out, value)
	}
	return out
}

func joinReviewText(parts ...string) string {
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return strings.Join(out, "\n\n")
}
