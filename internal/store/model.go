package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// ModelSettings is the organization's AI provider configuration.
type ModelSettings struct {
	OrganizationID   string    `json:"-"`
	Provider         string    `json:"provider"`
	Enabled          bool      `json:"enabled"`
	BaseURL          string    `json:"base_url"`
	Model            string    `json:"model"`
	APIKeyCiphertext string    `json:"-"`
	APIKeyLast4      string    `json:"api_key_last4,omitempty"`
	UpdatedBy        string    `json:"updated_by,omitempty"`
	UpdatedAt        time.Time `json:"updated_at,omitempty"`
}

// GetModelSettings returns configuration or safe defaults.
func (s *Store) GetModelSettings(ctx context.Context, organizationID string) (ModelSettings, error) {
	settings := ModelSettings{OrganizationID: organizationID}
	err := s.pool.QueryRow(ctx, `
		SELECT provider, enabled, base_url, model, COALESCE(api_key_ciphertext, ''),
			COALESCE(api_key_last4, ''), COALESCE(updated_by, ''), updated_at
		FROM model_settings
		WHERE organization_id = $1
	`, organizationID).Scan(&settings.Provider, &settings.Enabled, &settings.BaseURL, &settings.Model, &settings.APIKeyCiphertext, &settings.APIKeyLast4, &settings.UpdatedBy, &settings.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return settings, nil
	}
	if err != nil {
		return ModelSettings{}, fmt.Errorf("get model settings: %w", err)
	}
	return settings, nil
}

// UpsertModelSettings writes the organization's model configuration.
func (s *Store) UpsertModelSettings(ctx context.Context, settings ModelSettings) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO model_settings (organization_id, provider, enabled, base_url, model, api_key_ciphertext, api_key_last4, updated_by)
		VALUES ($1, $2, $3, $4, $5, NULLIF($6, ''), NULLIF($7, ''), NULLIF($8, ''))
		ON CONFLICT (organization_id) DO UPDATE
		SET provider = EXCLUDED.provider,
			enabled = EXCLUDED.enabled,
			base_url = EXCLUDED.base_url,
			model = EXCLUDED.model,
			api_key_ciphertext = EXCLUDED.api_key_ciphertext,
			api_key_last4 = EXCLUDED.api_key_last4,
			updated_by = EXCLUDED.updated_by,
			updated_at = now()
	`, settings.OrganizationID, settings.Provider, settings.Enabled, settings.BaseURL, settings.Model, settings.APIKeyCiphertext, settings.APIKeyLast4, settings.UpdatedBy)
	if err != nil {
		return fmt.Errorf("upsert model settings: %w", err)
	}
	return nil
}
