CREATE TABLE remediations (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    repository_id uuid NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
    scan_run_id uuid REFERENCES scan_runs(id) ON DELETE SET NULL,
    pull_request_number integer,
    head_revision text,
    base_revision text,
    head_ref text,
    base_ref text,
    trigger text NOT NULL DEFAULT 'pull_request_comment',
    status text NOT NULL DEFAULT 'offered'
        CHECK (status IN ('offered', 'queued', 'running', 'succeeded', 'partial', 'manual_required', 'failed', 'cancelled')),
    requested_by text,
    findings_count integer NOT NULL DEFAULT 0,
    fixed_count integer NOT NULL DEFAULT 0,
    manual_count integer NOT NULL DEFAULT 0,
    comment_id bigint,
    comment_url text,
    comment_body text,
    fix_pull_request_number integer,
    fix_pull_request_url text,
    branch_name text,
    summary text,
    error text,
    created_at timestamptz NOT NULL DEFAULT now(),
    requested_at timestamptz,
    started_at timestamptz,
    finished_at timestamptz,
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX remediations_repository_idx ON remediations (repository_id, created_at DESC);
CREATE INDEX remediations_status_idx ON remediations (status, created_at DESC);

CREATE TABLE remediation_items (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    remediation_id uuid NOT NULL REFERENCES remediations(id) ON DELETE CASCADE,
    finding_id uuid REFERENCES findings(id) ON DELETE SET NULL,
    engine text NOT NULL,
    title text NOT NULL,
    severity text NOT NULL DEFAULT 'unknown',
    path text,
    start_line integer,
    status text NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'fixed', 'manual', 'skipped')),
    detail text,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX remediation_items_remediation_idx ON remediation_items (remediation_id);
