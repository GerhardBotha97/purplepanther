CREATE TABLE organizations (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    slug text NOT NULL UNIQUE,
    name text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE users (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    oidc_subject text NOT NULL UNIQUE,
    email text,
    display_name text,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE memberships (
    organization_id uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role text NOT NULL CHECK (role IN ('admin', 'maintainer', 'viewer')),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (organization_id, user_id)
);

CREATE TABLE github_installations (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    installation_id bigint NOT NULL UNIQUE,
    account_login text NOT NULL,
    account_type text NOT NULL,
    suspended_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE repositories (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    installation_id uuid NOT NULL REFERENCES github_installations(id) ON DELETE CASCADE,
    github_id bigint NOT NULL UNIQUE,
    owner text NOT NULL,
    name text NOT NULL,
    full_name text NOT NULL,
    default_branch text NOT NULL DEFAULT 'main',
    private boolean NOT NULL DEFAULT false,
    archived boolean NOT NULL DEFAULT false,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (organization_id, full_name)
);

CREATE INDEX repositories_organization_idx ON repositories (organization_id, full_name);

CREATE TABLE webhook_deliveries (
    delivery_id text PRIMARY KEY,
    event text NOT NULL,
    action text,
    status text NOT NULL DEFAULT 'received'
        CHECK (status IN ('received', 'enqueued', 'processed', 'failed', 'ignored')),
    received_at timestamptz NOT NULL DEFAULT now(),
    processed_at timestamptz,
    last_error text
);

CREATE INDEX webhook_deliveries_received_idx ON webhook_deliveries (received_at DESC);

CREATE TABLE jobs (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id uuid REFERENCES organizations(id) ON DELETE CASCADE,
    repository_id uuid REFERENCES repositories(id) ON DELETE CASCADE,
    kind text NOT NULL,
    dedupe_key text,
    payload jsonb NOT NULL DEFAULT '{}'::jsonb,
    status text NOT NULL DEFAULT 'queued'
        CHECK (status IN ('queued', 'running', 'succeeded', 'failed', 'dead', 'cancelled')),
    priority integer NOT NULL DEFAULT 0,
    run_at timestamptz NOT NULL DEFAULT now(),
    attempts integer NOT NULL DEFAULT 0,
    max_attempts integer NOT NULL DEFAULT 3,
    lease_owner text,
    lease_expires_at timestamptz,
    last_error text,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    finished_at timestamptz
);

CREATE INDEX jobs_queue_idx ON jobs (status, run_at, priority DESC, created_at);
CREATE INDEX jobs_repository_idx ON jobs (repository_id, created_at DESC);
CREATE UNIQUE INDEX jobs_active_dedupe_idx ON jobs (dedupe_key)
    WHERE dedupe_key IS NOT NULL AND status IN ('queued', 'running');

CREATE TABLE scan_runs (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    repository_id uuid NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
    kind text NOT NULL,
    status text NOT NULL DEFAULT 'queued'
        CHECK (status IN ('queued', 'running', 'succeeded', 'failed', 'cancelled')),
    outcome text,
    base_revision text,
    head_revision text,
    coverage jsonb NOT NULL DEFAULT '{}'::jsonb,
    error text,
    started_at timestamptz,
    finished_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX scan_runs_repository_idx ON scan_runs (repository_id, created_at DESC);

CREATE TABLE findings (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    repository_id uuid NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
    engine text NOT NULL,
    fingerprint text NOT NULL,
    title text NOT NULL,
    description text,
    severity text NOT NULL DEFAULT 'unknown',
    confidence double precision,
    cwe text,
    status text NOT NULL DEFAULT 'open'
        CHECK (status IN ('open', 'in_review', 'confirmed', 'false_positive', 'risk_accepted', 'suppressed', 'remediated', 'reopened')),
    first_seen_at timestamptz NOT NULL DEFAULT now(),
    last_seen_at timestamptz NOT NULL DEFAULT now(),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (repository_id, engine, fingerprint)
);

CREATE INDEX findings_repository_status_idx ON findings (repository_id, status, severity);
CREATE INDEX findings_engine_idx ON findings (engine, last_seen_at DESC);

CREATE TABLE finding_occurrences (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    finding_id uuid NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    scan_run_id uuid NOT NULL REFERENCES scan_runs(id) ON DELETE CASCADE,
    revision text NOT NULL,
    path text NOT NULL,
    start_line integer NOT NULL,
    end_line integer NOT NULL,
    evidence jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX finding_occurrences_finding_idx ON finding_occurrences (finding_id, created_at DESC);
CREATE INDEX finding_occurrences_scan_idx ON finding_occurrences (scan_run_id);

CREATE TABLE ai_runs (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    scan_run_id uuid NOT NULL REFERENCES scan_runs(id) ON DELETE CASCADE,
    provider text NOT NULL,
    model text NOT NULL,
    skill text NOT NULL,
    prompt_version text NOT NULL,
    context_digest text,
    input_tokens integer,
    output_tokens integer,
    estimated_cost_usd numeric(12, 6),
    status text NOT NULL DEFAULT 'running'
        CHECK (status IN ('running', 'succeeded', 'failed', 'cancelled')),
    error text,
    started_at timestamptz NOT NULL DEFAULT now(),
    finished_at timestamptz
);

CREATE INDEX ai_runs_scan_idx ON ai_runs (scan_run_id);

CREATE TABLE audit_events (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    actor text NOT NULL,
    action text NOT NULL,
    target text,
    metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX audit_events_organization_idx ON audit_events (organization_id, created_at DESC);

CREATE TABLE outbox (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    topic text NOT NULL,
    payload jsonb NOT NULL,
    status text NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'processing', 'succeeded', 'dead')),
    attempts integer NOT NULL DEFAULT 0,
    available_at timestamptz NOT NULL DEFAULT now(),
    created_at timestamptz NOT NULL DEFAULT now(),
    processed_at timestamptz,
    last_error text
);

CREATE INDEX outbox_pending_idx ON outbox (status, available_at);

CREATE TABLE sbom_artifacts (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    repository_id uuid NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
    scan_run_id uuid NOT NULL REFERENCES scan_runs(id) ON DELETE CASCADE,
    format text NOT NULL CHECK (format IN ('cyclonedx-json', 'spdx-json')),
    spec_version text NOT NULL,
    digest text NOT NULL,
    size_bytes bigint NOT NULL,
    content bytea NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (scan_run_id, format)
);

CREATE TABLE dependency_snapshots (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    repository_id uuid NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
    scan_run_id uuid NOT NULL REFERENCES scan_runs(id) ON DELETE CASCADE,
    revision text NOT NULL,
    status text NOT NULL DEFAULT 'complete',
    coverage jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX dependency_snapshots_repository_idx ON dependency_snapshots (repository_id, created_at DESC);

CREATE TABLE packages (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    ecosystem text NOT NULL,
    name text NOT NULL,
    version text NOT NULL,
    purl text,
    UNIQUE (ecosystem, name, version)
);

CREATE TABLE dependency_edges (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    snapshot_id uuid NOT NULL REFERENCES dependency_snapshots(id) ON DELETE CASCADE,
    from_package_id uuid NOT NULL REFERENCES packages(id),
    to_package_id uuid NOT NULL REFERENCES packages(id),
    scope text NOT NULL DEFAULT 'unknown',
    source_file text,
    UNIQUE (snapshot_id, from_package_id, to_package_id, scope, source_file)
);

CREATE INDEX dependency_edges_snapshot_idx ON dependency_edges (snapshot_id);

CREATE TABLE advisories (
    id text PRIMARY KEY,
    source text NOT NULL,
    summary text,
    details text,
    aliases jsonb NOT NULL DEFAULT '[]'::jsonb,
    severity jsonb NOT NULL DEFAULT '[]'::jsonb,
    affected jsonb NOT NULL DEFAULT '[]'::jsonb,
    published_at timestamptz,
    modified_at timestamptz,
    withdrawn_at timestamptz,
    raw_digest text
);

CREATE INDEX advisories_source_idx ON advisories (source, modified_at DESC);

CREATE TABLE advisory_matches (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    snapshot_id uuid NOT NULL REFERENCES dependency_snapshots(id) ON DELETE CASCADE,
    package_id uuid NOT NULL REFERENCES packages(id),
    advisory_id text NOT NULL REFERENCES advisories(id),
    matcher_version text NOT NULL,
    status text NOT NULL DEFAULT 'affected',
    evidence jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (snapshot_id, package_id, advisory_id, matcher_version)
);

CREATE INDEX advisory_matches_advisory_idx ON advisory_matches (advisory_id);

CREATE TABLE license_findings (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    snapshot_id uuid NOT NULL REFERENCES dependency_snapshots(id) ON DELETE CASCADE,
    package_id uuid NOT NULL REFERENCES packages(id),
    license text,
    expression text,
    policy_status text NOT NULL DEFAULT 'unknown',
    provenance text NOT NULL DEFAULT 'unknown',
    evidence jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX license_findings_snapshot_idx ON license_findings (snapshot_id);

CREATE TABLE risk_acceptances (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    finding_id uuid NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    actor text NOT NULL,
    reason text NOT NULL,
    expires_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    revoked_at timestamptz
);

CREATE INDEX risk_acceptances_finding_idx ON risk_acceptances (finding_id, created_at DESC);

CREATE TABLE advisory_sync_runs (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    source text NOT NULL,
    generation text,
    status text NOT NULL DEFAULT 'running'
        CHECK (status IN ('running', 'succeeded', 'failed')),
    started_at timestamptz NOT NULL DEFAULT now(),
    finished_at timestamptz,
    error text,
    stats jsonb NOT NULL DEFAULT '{}'::jsonb
);
