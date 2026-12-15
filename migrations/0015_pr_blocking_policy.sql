CREATE TABLE organization_policies (
    organization_id uuid PRIMARY KEY REFERENCES organizations(id) ON DELETE CASCADE,
    block_severity text NOT NULL DEFAULT 'off'
        CHECK (block_severity IN ('off', 'critical', 'high', 'medium', 'low')),
    block_ai_sast boolean NOT NULL DEFAULT false,
    updated_by text,
    updated_at timestamptz NOT NULL DEFAULT now()
);
