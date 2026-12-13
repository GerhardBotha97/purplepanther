CREATE TABLE repository_settings (
    repository_id uuid PRIMARY KEY REFERENCES repositories(id) ON DELETE CASCADE,
    enforcement boolean NOT NULL DEFAULT false,
    severity_threshold text NOT NULL DEFAULT 'high',
    denied_licenses text[] NOT NULL DEFAULT '{AGPL-3.0-only}',
    updated_at timestamptz NOT NULL DEFAULT now()
);
