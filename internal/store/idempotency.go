package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// IdempotentResponse is a stored response for a replayable request.
type IdempotentResponse struct {
	Status      int
	ContentType string
	Body        []byte
}

// GetIdempotentResponse returns a non-expired stored response.
func (s *Store) GetIdempotentResponse(ctx context.Context, key, principalID, method, path string) (IdempotentResponse, bool, error) {
	var response IdempotentResponse
	err := s.pool.QueryRow(ctx, `
		SELECT status, COALESCE(content_type, ''), response_body
		FROM idempotency_keys
		WHERE key = $1 AND principal_id = $2 AND method = $3 AND path = $4
		  AND expires_at > now()
	`, key, principalID, method, path).Scan(&response.Status, &response.ContentType, &response.Body)
	if errors.Is(err, pgx.ErrNoRows) {
		return IdempotentResponse{}, false, nil
	}
	if err != nil {
		return IdempotentResponse{}, false, fmt.Errorf("get idempotent response: %w", err)
	}
	return response, true, nil
}

// SaveIdempotentResponse stores a response once.
func (s *Store) SaveIdempotentResponse(ctx context.Context, key, principalID, method, path string, response IdempotentResponse) (bool, error) {
	tag, err := s.pool.Exec(ctx, `
		INSERT INTO idempotency_keys (key, principal_id, method, path, status, content_type, response_body, expires_at)
		VALUES ($1, $2, $3, $4, $5, NULLIF($6, ''), $7, $8)
		ON CONFLICT (key, principal_id) DO NOTHING
	`, key, principalID, method, path, response.Status, response.ContentType, response.Body, time.Now().Add(24*time.Hour))
	if err != nil {
		return false, fmt.Errorf("save idempotent response: %w", err)
	}
	return tag.RowsAffected() == 1, nil
}
