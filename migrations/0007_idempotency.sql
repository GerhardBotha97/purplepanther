CREATE TABLE idempotency_keys (
    key text NOT NULL,
    principal_id text NOT NULL,
    method text NOT NULL,
    path text NOT NULL,
    status integer NOT NULL,
    content_type text,
    response_body bytea NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (key, principal_id)
);

CREATE INDEX idempotency_keys_expires_idx ON idempotency_keys (expires_at);
