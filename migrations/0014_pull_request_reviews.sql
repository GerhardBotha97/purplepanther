CREATE TABLE pull_request_reviews (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    repository_id uuid NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
    pull_request_number integer NOT NULL,
    title text NOT NULL DEFAULT '',
    html_url text NOT NULL DEFAULT '',
    author text NOT NULL DEFAULT '',
    head_ref text NOT NULL DEFAULT '',
    base_ref text NOT NULL DEFAULT '',
    head_revision text NOT NULL DEFAULT '',
    state text NOT NULL DEFAULT 'open'
        CHECK (state IN ('open', 'closed', 'merged')),
    draft boolean NOT NULL DEFAULT false,
    comment_id bigint,
    comment_url text NOT NULL DEFAULT '',
    comment_body text NOT NULL DEFAULT '',
    scan_run_id uuid REFERENCES scan_runs(id) ON DELETE SET NULL,
    remediation_id uuid REFERENCES remediations(id) ON DELETE SET NULL,
    findings_count integer NOT NULL DEFAULT 0,
    critical_count integer NOT NULL DEFAULT 0,
    high_count integer NOT NULL DEFAULT 0,
    medium_count integer NOT NULL DEFAULT 0,
    low_count integer NOT NULL DEFAULT 0,
    informational_count integer NOT NULL DEFAULT 0,
    highest_severity text NOT NULL DEFAULT '',
    actionable boolean NOT NULL DEFAULT false,
    last_scanned_at timestamptz NOT NULL DEFAULT now(),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (repository_id, pull_request_number)
);

CREATE INDEX pull_request_reviews_repo_state_idx
    ON pull_request_reviews (repository_id, state, last_scanned_at DESC);
CREATE INDEX pull_request_reviews_state_scanned_idx
    ON pull_request_reviews (state, last_scanned_at DESC);
