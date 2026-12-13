ALTER TABLE findings
    ADD COLUMN severity_override text,
    ADD COLUMN severity_override_reason text,
    ADD COLUMN severity_override_by text,
    ADD COLUMN severity_override_at timestamptz;

ALTER TABLE findings
    ADD CONSTRAINT findings_severity_override_check
    CHECK (
        severity_override IS NULL OR severity_override IN (
            'critical', 'high', 'medium', 'low', 'informational', 'unknown'
        )
    );

CREATE INDEX findings_effective_severity_idx
    ON findings (repository_id, COALESCE(severity_override, severity));
