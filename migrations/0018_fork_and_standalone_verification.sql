-- Standalone PR verification runs, fork metadata for remediation, and PR review
-- fork metadata.
ALTER TABLE verification_runs ALTER COLUMN remediation_id DROP NOT NULL;
ALTER TABLE verification_runs ADD COLUMN scan_run_id uuid REFERENCES scan_runs(id) ON DELETE CASCADE;
ALTER TABLE verification_runs ADD COLUMN trigger text NOT NULL DEFAULT 'remediation';
ALTER TABLE verification_runs ADD COLUMN base_revision text;
ALTER TABLE verification_runs ADD COLUMN head_revision text;

CREATE INDEX verification_runs_scan_idx
    ON verification_runs (scan_run_id, created_at DESC);
CREATE INDEX verification_runs_repository_idx
    ON verification_runs (repository_id, created_at DESC);

ALTER TABLE remediations ADD COLUMN head_repo_owner text;
ALTER TABLE remediations ADD COLUMN head_repo_name text;
ALTER TABLE remediations ADD COLUMN head_repo_full_name text;

ALTER TABLE pull_request_reviews ADD COLUMN head_repo_full_name text NOT NULL DEFAULT '';
