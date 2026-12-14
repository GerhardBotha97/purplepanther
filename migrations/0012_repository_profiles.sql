CREATE TABLE repository_profiles (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    repository_id uuid NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
    scan_run_id uuid REFERENCES scan_runs(id) ON DELETE SET NULL,
    revision text,
    profile jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX repository_profiles_repo_idx
    ON repository_profiles (repository_id, created_at DESC);
