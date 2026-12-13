CREATE TABLE snapshot_packages (
    snapshot_id uuid NOT NULL REFERENCES dependency_snapshots(id) ON DELETE CASCADE,
    package_id uuid NOT NULL REFERENCES packages(id) ON DELETE CASCADE,
    scope text NOT NULL DEFAULT 'unknown',
    source_file text,
    direct boolean NOT NULL DEFAULT false,
    PRIMARY KEY (snapshot_id, package_id, scope, source_file)
);

CREATE INDEX snapshot_packages_package_idx ON snapshot_packages (package_id);
