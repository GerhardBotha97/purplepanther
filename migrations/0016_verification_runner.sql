CREATE TABLE repository_verification_configs (
    repository_id uuid PRIMARY KEY REFERENCES repositories(id) ON DELETE CASCADE,
    enabled boolean NOT NULL DEFAULT false,
    projects jsonb NOT NULL DEFAULT '[]'::jsonb,
    updated_by text,
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE verification_runs (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    repository_id uuid NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
    remediation_id uuid NOT NULL REFERENCES remediations(id) ON DELETE CASCADE,
    status text NOT NULL CHECK (status IN ('passed', 'failed', 'baseline_failed', 'error', 'not_configured')),
    summary text NOT NULL DEFAULT '',
    result jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX verification_runs_remediation_idx
    ON verification_runs (remediation_id, created_at DESC);
