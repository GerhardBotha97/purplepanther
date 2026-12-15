package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// OutboxMessage is a durable, at-least-once publication record for external
// side effects such as GitHub check runs and pull request comments.
type OutboxMessage struct {
	ID             string          `json:"id"`
	OrganizationID string          `json:"organization_id"`
	Topic          string          `json:"topic"`
	Payload        json.RawMessage `json:"payload"`
	Status         string          `json:"status"`
	Attempts       int             `json:"attempts"`
	AvailableAt    time.Time       `json:"available_at"`
	CreatedAt      time.Time       `json:"created_at"`
	ProcessedAt    *time.Time      `json:"processed_at,omitempty"`
	LastError      string          `json:"last_error,omitempty"`
}

const outboxMaxAttempts = 5

// EnqueueOutbox persists a publication message atomically with the caller's
// transaction when called through EnqueueOutboxTx.
func (s *Store) EnqueueOutbox(ctx context.Context, organizationID, topic string, payload any) (string, error) {
	raw, err := marshalOutboxPayload(payload)
	if err != nil {
		return "", err
	}
	var id string
	if err := s.pool.QueryRow(ctx, `
		INSERT INTO outbox (organization_id, topic, payload)
		VALUES ($1, $2, $3::jsonb)
		RETURNING id::text
	`, organizationID, topic, string(raw)).Scan(&id); err != nil {
		return "", fmt.Errorf("enqueue outbox: %w", err)
	}
	return id, nil
}

// EnqueueOutboxTx persists an outbox message inside an existing transaction.
func EnqueueOutboxTx(ctx context.Context, tx pgx.Tx, organizationID, topic string, payload any) (string, error) {
	raw, err := marshalOutboxPayload(payload)
	if err != nil {
		return "", err
	}
	var id string
	if err := tx.QueryRow(ctx, `
		INSERT INTO outbox (organization_id, topic, payload)
		VALUES ($1, $2, $3::jsonb)
		RETURNING id::text
	`, organizationID, topic, string(raw)).Scan(&id); err != nil {
		return "", fmt.Errorf("enqueue outbox: %w", err)
	}
	return id, nil
}

func marshalOutboxPayload(payload any) ([]byte, error) {
	if payload == nil {
		return []byte(`{}`), nil
	}
	if raw, ok := payload.([]byte); ok {
		return raw, nil
	}
	if raw, ok := payload.(json.RawMessage); ok {
		return raw, nil
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshal outbox payload: %w", err)
	}
	return raw, nil
}

// ClaimOutbox leases due pending messages using SKIP LOCKED so multiple
// workers can drain the outbox safely. Claimed rows are marked processing and
// made reclaimable after lease.
func (s *Store) ClaimOutbox(ctx context.Context, limit int, lease time.Duration) ([]OutboxMessage, error) {
	if limit <= 0 || limit > 100 {
		limit = 10
	}
	if lease <= 0 {
		lease = 2 * time.Minute
	}
	rows, err := s.pool.Query(ctx, `
		WITH candidate AS (
			SELECT id
			FROM outbox
			WHERE (status = 'pending' AND available_at <= now())
			   OR (status = 'processing' AND processed_at IS NULL AND available_at <= now())
			ORDER BY available_at, created_at
			FOR UPDATE SKIP LOCKED
			LIMIT $1
		)
		UPDATE outbox o
		SET status = 'processing',
			attempts = o.attempts + 1,
			available_at = now() + make_interval(secs => $2)
		FROM candidate
		WHERE o.id = candidate.id
		RETURNING o.id::text, o.organization_id::text, o.topic, o.payload, o.status,
			o.attempts, o.available_at, o.created_at, o.processed_at, COALESCE(o.last_error, '')
	`, limit, int(lease.Seconds()))
	if err != nil {
		return nil, fmt.Errorf("claim outbox: %w", err)
	}
	defer rows.Close()
	var out []OutboxMessage
	for rows.Next() {
		var msg OutboxMessage
		var payload []byte
		if err := rows.Scan(
			&msg.ID, &msg.OrganizationID, &msg.Topic, &payload, &msg.Status,
			&msg.Attempts, &msg.AvailableAt, &msg.CreatedAt, &msg.ProcessedAt, &msg.LastError,
		); err != nil {
			return nil, fmt.Errorf("scan outbox: %w", err)
		}
		msg.Payload = json.RawMessage(payload)
		out = append(out, msg)
	}
	return out, rows.Err()
}

// CompleteOutbox marks a message succeeded, fencing on the current attempt.
func (s *Store) CompleteOutbox(ctx context.Context, id string, attempt int) error {
	tag, err := s.pool.Exec(ctx, `
		UPDATE outbox
		SET status = 'succeeded',
			processed_at = now(),
			last_error = NULL
		WHERE id = $1 AND status = 'processing' AND attempts = $2
	`, id, attempt)
	if err != nil {
		return fmt.Errorf("complete outbox: %w", err)
	}
	if tag.RowsAffected() != 1 {
		return fmt.Errorf("complete outbox %s: lease lost", id)
	}
	return nil
}

// FailOutbox schedules retry with bounded exponential backoff or marks dead.
func (s *Store) FailOutbox(ctx context.Context, id string, attempt int, message string) error {
	tag, err := s.pool.Exec(ctx, `
		UPDATE outbox
		SET status = CASE WHEN attempts >= $3 THEN 'dead' ELSE 'pending' END,
			available_at = CASE
				WHEN attempts >= $3 THEN available_at
				ELSE now() + make_interval(secs => LEAST(300, (5 * power(2, attempts))::int))
			END,
			last_error = $4
		WHERE id = $1 AND status = 'processing' AND attempts = $2
	`, id, attempt, outboxMaxAttempts, message)
	if err != nil {
		return fmt.Errorf("fail outbox: %w", err)
	}
	if tag.RowsAffected() != 1 {
		return fmt.Errorf("fail outbox %s: lease lost", id)
	}
	return nil
}

// RetryOutboxMessage requeues a dead/failed message for reconciliation.
func (s *Store) RetryOutboxMessage(ctx context.Context, id string) error {
	tag, err := s.pool.Exec(ctx, `
		UPDATE outbox
		SET status = 'pending',
			attempts = 0,
			available_at = now(),
			last_error = NULL,
			processed_at = NULL
		WHERE id = $1 AND status IN ('dead', 'failed')
	`, id)
	if err != nil {
		return fmt.Errorf("retry outbox message: %w", err)
	}
	if tag.RowsAffected() != 1 {
		return fmt.Errorf("outbox message %s is not dead or failed", id)
	}
	return nil
}

// GetOutbox returns one message for reconciliation and tests.
func (s *Store) GetOutbox(ctx context.Context, id string) (OutboxMessage, error) {
	var msg OutboxMessage
	var payload []byte
	err := s.pool.QueryRow(ctx, `
		SELECT id::text, organization_id::text, topic, payload, status, attempts,
			available_at, created_at, processed_at, COALESCE(last_error, '')
		FROM outbox WHERE id = $1
	`, id).Scan(
		&msg.ID, &msg.OrganizationID, &msg.Topic, &payload, &msg.Status,
		&msg.Attempts, &msg.AvailableAt, &msg.CreatedAt, &msg.ProcessedAt, &msg.LastError,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return OutboxMessage{}, fmt.Errorf("outbox message not found")
	}
	if err != nil {
		return OutboxMessage{}, fmt.Errorf("get outbox: %w", err)
	}
	msg.Payload = json.RawMessage(payload)
	return msg, nil
}
