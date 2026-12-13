CREATE TABLE model_settings (
    organization_id uuid PRIMARY KEY REFERENCES organizations(id) ON DELETE CASCADE,
    enabled boolean NOT NULL DEFAULT false,
    base_url text NOT NULL DEFAULT '',
    model text NOT NULL DEFAULT '',
    api_key_ciphertext text,
    api_key_last4 text,
    updated_by text,
    updated_at timestamptz NOT NULL DEFAULT now()
);
