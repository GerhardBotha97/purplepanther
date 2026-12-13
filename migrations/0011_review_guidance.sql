CREATE TABLE review_guidance (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    repository_id uuid REFERENCES repositories(id) ON DELETE CASCADE,
    review_focus text NOT NULL DEFAULT '',
    review_instructions text NOT NULL DEFAULT '',
    ignore_instructions text NOT NULL DEFAULT '',
    ignored_paths text[] NOT NULL DEFAULT '{}',
    updated_by text,
    updated_at timestamptz NOT NULL DEFAULT now(),
    CHECK (review_focus IN ('', 'security', 'quality', 'custom'))
);

CREATE UNIQUE INDEX review_guidance_org_idx
    ON review_guidance (organization_id)
    WHERE repository_id IS NULL;

CREATE UNIQUE INDEX review_guidance_repo_idx
    ON review_guidance (organization_id, repository_id)
    WHERE repository_id IS NOT NULL;
