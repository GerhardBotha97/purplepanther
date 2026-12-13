package store

import (
	"context"
	"fmt"
	"time"
)

// AIRun is one model execution record.
type AIRun struct {
	ID            string     `json:"id"`
	ScanRunID     string     `json:"scan_run_id"`
	Provider      string     `json:"provider"`
	Model         string     `json:"model"`
	Skill         string     `json:"skill"`
	PromptVersion string     `json:"prompt_version"`
	InputTokens   int        `json:"input_tokens"`
	OutputTokens  int        `json:"output_tokens"`
	CostUSD       float64    `json:"cost_usd"`
	Status        string     `json:"status"`
	Error         string     `json:"error,omitempty"`
	StartedAt     time.Time  `json:"started_at"`
	FinishedAt    *time.Time `json:"finished_at,omitempty"`
}

// CreateAIRun starts a model execution record.
func (s *Store) CreateAIRun(ctx context.Context, scanRunID, provider, model, skill, promptVersion, contextDigest string) (string, error) {
	var id string
	err := s.pool.QueryRow(ctx, `
		INSERT INTO ai_runs (scan_run_id, provider, model, skill, prompt_version, context_digest)
		VALUES ($1, $2, $3, $4, $5, NULLIF($6, ''))
		RETURNING id::text
	`, scanRunID, provider, model, skill, promptVersion, contextDigest).Scan(&id)
	if err != nil {
		return "", fmt.Errorf("create AI run: %w", err)
	}
	return id, nil
}

// FinishAIRun records model usage, cost, and final status.
func (s *Store) FinishAIRun(ctx context.Context, id, status, message string, inputTokens, outputTokens int, costUSD float64) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE ai_runs
		SET status = $2,
			error = NULLIF($3, ''),
			input_tokens = $4,
			output_tokens = $5,
			estimated_cost_usd = $6,
			finished_at = now()
		WHERE id = $1
	`, id, status, message, inputTokens, outputTokens, costUSD)
	if err != nil {
		return fmt.Errorf("finish AI run: %w", err)
	}
	return nil
}

// ListAIRuns returns recent model executions.
func (s *Store) ListAIRuns(ctx context.Context, limit int) ([]AIRun, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := s.pool.Query(ctx, `
		SELECT id::text, scan_run_id::text, provider, model, skill, prompt_version,
			COALESCE(input_tokens, 0), COALESCE(output_tokens, 0), COALESCE(estimated_cost_usd, 0),
			status, COALESCE(error, ''), started_at, finished_at
		FROM ai_runs
		ORDER BY started_at DESC
		LIMIT $1
	`, limit)
	if err != nil {
		return nil, fmt.Errorf("list AI runs: %w", err)
	}
	defer rows.Close()
	var out []AIRun
	for rows.Next() {
		var run AIRun
		if err := rows.Scan(&run.ID, &run.ScanRunID, &run.Provider, &run.Model, &run.Skill, &run.PromptVersion, &run.InputTokens, &run.OutputTokens, &run.CostUSD, &run.Status, &run.Error, &run.StartedAt, &run.FinishedAt); err != nil {
			return nil, fmt.Errorf("scan AI run: %w", err)
		}
		out = append(out, run)
	}
	return out, rows.Err()
}
