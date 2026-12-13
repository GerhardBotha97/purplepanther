package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/purplepanther/purplepanther/internal/auth"
)

// APIToken is token metadata returned to administrators.
type APIToken struct {
	ID             string     `json:"id"`
	Name           string     `json:"name"`
	Role           string     `json:"role"`
	Repositories   []string   `json:"repositories,omitempty"`
	OrganizationID string     `json:"organization_id"`
	CreatedAt      time.Time  `json:"created_at"`
	LastUsedAt     *time.Time `json:"last_used_at,omitempty"`
	ExpiresAt      *time.Time `json:"expires_at,omitempty"`
	RevokedAt      *time.Time `json:"revoked_at,omitempty"`
}

// LookupAPIToken resolves a token hash to a principal.
func (s *Store) LookupAPIToken(ctx context.Context, tokenHash string) (auth.TokenPrincipal, error) {
	var record auth.TokenPrincipal
	var role string
	var allRepositories bool
	var repositories []string
	err := s.pool.QueryRow(ctx, `
		SELECT id::text, name, role, repository_ids IS NULL,
			COALESCE(repository_ids, '{}'::text[]), expires_at, revoked_at
		FROM api_tokens
		WHERE token_hash = $1
	`, tokenHash).Scan(&record.ID, &record.Name, &role, &allRepositories, &repositories, &record.ExpiresAt, &record.RevokedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return auth.TokenPrincipal{}, fmt.Errorf("API token not found")
	}
	if err != nil {
		return auth.TokenPrincipal{}, fmt.Errorf("lookup API token: %w", err)
	}
	record.Role = auth.Role(role)
	if allRepositories {
		record.Repositories = nil
	} else {
		record.Repositories = repositories
	}
	return record, nil
}

// TouchAPIToken updates last-used time.
func (s *Store) TouchAPIToken(ctx context.Context, id string) error {
	_, err := s.pool.Exec(ctx, `UPDATE api_tokens SET last_used_at = now() WHERE id = $1`, id)
	return err
}

// CreateAPIToken stores a hashed token and returns its ID.
func (s *Store) CreateAPIToken(ctx context.Context, organizationID, name, tokenHash, role string, repositories []string, expiresAt *time.Time) (string, error) {
	var id string
	err := s.pool.QueryRow(ctx, `
		INSERT INTO api_tokens (organization_id, name, token_hash, role, repository_ids, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6)
		RETURNING id::text
	`, organizationID, name, tokenHash, role, repositories, expiresAt).Scan(&id)
	if err != nil {
		return "", fmt.Errorf("create API token: %w", err)
	}
	return id, nil
}

// ListAPITokens returns token metadata for one organization.
func (s *Store) ListAPITokens(ctx context.Context, organizationID string, limit int) ([]APIToken, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := s.pool.Query(ctx, `
		SELECT id::text, name, role, repository_ids, organization_id::text,
			created_at, last_used_at, expires_at, revoked_at
		FROM api_tokens
		WHERE organization_id = $1
		ORDER BY created_at DESC
		LIMIT $2
	`, organizationID, limit)
	if err != nil {
		return nil, fmt.Errorf("list API tokens: %w", err)
	}
	defer rows.Close()
	var out []APIToken
	for rows.Next() {
		var token APIToken
		if err := rows.Scan(&token.ID, &token.Name, &token.Role, &token.Repositories, &token.OrganizationID, &token.CreatedAt, &token.LastUsedAt, &token.ExpiresAt, &token.RevokedAt); err != nil {
			return nil, fmt.Errorf("scan API token: %w", err)
		}
		out = append(out, token)
	}
	return out, rows.Err()
}

// RevokeAPIToken revokes a token in one organization.
func (s *Store) RevokeAPIToken(ctx context.Context, organizationID, id string) error {
	tag, err := s.pool.Exec(ctx, `
		UPDATE api_tokens SET revoked_at = now()
		WHERE id = $1 AND organization_id = $2 AND revoked_at IS NULL
	`, id, organizationID)
	if err != nil {
		return fmt.Errorf("revoke API token: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("API token not found")
	}
	return nil
}

// EnsureBootstrapToken inserts a known admin token hash if it does not exist.
func (s *Store) EnsureBootstrapToken(ctx context.Context, organizationID, name, tokenHash string) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO api_tokens (organization_id, name, token_hash, role)
		VALUES ($1, $2, $3, 'admin')
		ON CONFLICT (token_hash) DO NOTHING
	`, organizationID, name, tokenHash)
	if err != nil {
		return fmt.Errorf("ensure bootstrap token: %w", err)
	}
	return nil
}
