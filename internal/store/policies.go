package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// BlockingPolicy is the organization-level PR blocking policy.
type BlockingPolicy struct {
	OrganizationID string    `json:"organization_id,omitempty"`
	BlockSeverity  string    `json:"block_severity"`
	BlockAiSast    bool      `json:"block_ai_sast"`
	UpdatedBy      string    `json:"updated_by,omitempty"`
	UpdatedAt      time.Time `json:"updated_at,omitempty"`
}

// GetBlockingPolicy returns the organization's PR blocking policy. When no
// row exists it returns the safe advisory default (off).
func (s *Store) GetBlockingPolicy(ctx context.Context, organizationID string) (BlockingPolicy, error) {
	policy := BlockingPolicy{
		OrganizationID: organizationID,
		BlockSeverity:  "off",
	}
	err := s.pool.QueryRow(ctx, `
		SELECT block_severity, block_ai_sast, COALESCE(updated_by, ''), updated_at
		FROM organization_policies
		WHERE organization_id = $1
	`, organizationID).Scan(&policy.BlockSeverity, &policy.BlockAiSast, &policy.UpdatedBy, &policy.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return policy, nil
	}
	if err != nil {
		return BlockingPolicy{}, fmt.Errorf("get blocking policy: %w", err)
	}
	return policy, nil
}

// UpsertBlockingPolicy writes the organization's PR blocking policy.
func (s *Store) UpsertBlockingPolicy(ctx context.Context, policy BlockingPolicy) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO organization_policies (organization_id, block_severity, block_ai_sast, updated_by)
		VALUES ($1, $2, $3, NULLIF($4, ''))
		ON CONFLICT (organization_id) DO UPDATE
		SET block_severity = EXCLUDED.block_severity,
			block_ai_sast = EXCLUDED.block_ai_sast,
			updated_by = EXCLUDED.updated_by,
			updated_at = now()
	`, policy.OrganizationID, policy.BlockSeverity, policy.BlockAiSast, policy.UpdatedBy)
	if err != nil {
		return fmt.Errorf("upsert blocking policy: %w", err)
	}
	return nil
}
