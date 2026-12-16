package store

import (
	"context"
	"encoding/json"
	"fmt"
	"time"
)

// PackageRecord is a normalized package occurrence input.
type PackageRecord struct {
	Ecosystem  string
	Name       string
	Version    string
	PURL       string
	Scope      string
	SourceFile string
	Direct     bool
}

// SBOMRecord is artifact metadata without content.
type SBOMRecord struct {
	ID           string    `json:"id"`
	RepositoryID string    `json:"repository_id"`
	Format       string    `json:"format"`
	SpecVersion  string    `json:"spec_version"`
	Digest       string    `json:"digest"`
	SizeBytes    int64     `json:"size_bytes"`
	CreatedAt    time.Time `json:"created_at"`
}

// DependencyRow is a package in the latest snapshot for its repository.
type DependencyRow struct {
	ID         string `json:"id"`
	Ecosystem  string `json:"ecosystem"`
	Name       string `json:"name"`
	Version    string `json:"version"`
	PURL       string `json:"purl,omitempty"`
	Scope      string `json:"scope"`
	SourceFile string `json:"source_file,omitempty"`
	Direct     bool   `json:"direct"`
}

// LicenseRow is a license policy finding.
type LicenseRow struct {
	ID         string `json:"id"`
	Package    string `json:"package"`
	Version    string `json:"version"`
	License    string `json:"license,omitempty"`
	Status     string `json:"status"`
	Provenance string `json:"provenance"`
}

// CreateDependencySnapshot records an inventory generation.
func (s *Store) CreateDependencySnapshot(ctx context.Context, organizationID, repositoryID, scanRunID, revision string, coverage []byte) (string, error) {
	if len(coverage) == 0 {
		coverage = []byte(`{}`)
	}
	var id string
	err := s.pool.QueryRow(ctx, `
		INSERT INTO dependency_snapshots (organization_id, repository_id, scan_run_id, revision, status, coverage)
		VALUES ($1, $2, $3, $4, 'complete', $5::jsonb)
		RETURNING id::text
	`, organizationID, repositoryID, scanRunID, revision, string(coverage)).Scan(&id)
	if err != nil {
		return "", fmt.Errorf("create dependency snapshot: %w", err)
	}
	return id, nil
}

// UpsertPackage returns the stable package ID.
func (s *Store) UpsertPackage(ctx context.Context, pkg PackageRecord) (string, error) {
	var id string
	err := s.pool.QueryRow(ctx, `
		INSERT INTO packages (ecosystem, name, version, purl)
		VALUES ($1, $2, $3, NULLIF($4, ''))
		ON CONFLICT (ecosystem, name, version) DO UPDATE SET purl = COALESCE(EXCLUDED.purl, packages.purl)
		RETURNING id::text
	`, pkg.Ecosystem, pkg.Name, pkg.Version, pkg.PURL).Scan(&id)
	if err != nil {
		return "", fmt.Errorf("upsert package: %w", err)
	}
	return id, nil
}

// AddSnapshotPackage links a package occurrence to a snapshot.
func (s *Store) AddSnapshotPackage(ctx context.Context, snapshotID, packageID, scope, sourceFile string, direct bool) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO snapshot_packages (snapshot_id, package_id, scope, source_file, direct)
		VALUES ($1, $2, $3, NULLIF($4, ''), $5)
		ON CONFLICT DO NOTHING
	`, snapshotID, packageID, scope, sourceFile, direct)
	if err != nil {
		return fmt.Errorf("add snapshot package: %w", err)
	}
	return nil
}

// UpsertAdvisory records an advisory used by the matcher.
func (s *Store) UpsertAdvisory(ctx context.Context, id, title, summary, severity string, affected []string, fixed string, aliases []string) error {
	aliasJSON, _ := json.Marshal(aliases)
	severityJSON, _ := json.Marshal([]map[string]string{{"type": "severity", "score": severity}})
	affectedJSON, _ := json.Marshal(affected)
	_, err := s.pool.Exec(ctx, `
		INSERT INTO advisories (id, source, summary, details, aliases, severity, affected, raw_digest)
		VALUES ($1, 'fixture', $2, $3, $4::jsonb, $5::jsonb, $6::jsonb, $7)
		ON CONFLICT (id) DO UPDATE
		SET summary = EXCLUDED.summary,
			details = CASE
				WHEN advisories.source = 'osv' AND COALESCE(advisories.details, '') <> ''
				THEN advisories.details
				ELSE EXCLUDED.details
			END,
			aliases = CASE
				WHEN advisories.source = 'osv' AND jsonb_array_length(advisories.aliases) > 0
				THEN advisories.aliases
				ELSE EXCLUDED.aliases
			END,
			severity = CASE
				WHEN advisories.source = 'osv' AND jsonb_array_length(advisories.severity) > 0
				THEN advisories.severity
				ELSE EXCLUDED.severity
			END,
			affected = CASE
				WHEN advisories.source = 'osv' AND jsonb_typeof(advisories.affected) = 'array'
					AND jsonb_array_length(advisories.affected) > 0
					AND jsonb_typeof(advisories.affected->0) = 'object'
				THEN advisories.affected
				ELSE EXCLUDED.affected
			END,
			raw_digest = CASE
				WHEN advisories.source = 'osv' AND COALESCE(advisories.raw_digest, '') <> ''
				THEN advisories.raw_digest
				ELSE EXCLUDED.raw_digest
			END
	`, id, title, summary, string(aliasJSON), string(severityJSON), string(affectedJSON), fixed)
	if err != nil {
		return fmt.Errorf("upsert advisory: %w", err)
	}
	return nil
}

// InsertAdvisoryMatch records one affected package/advisory pair.
func (s *Store) InsertAdvisoryMatch(ctx context.Context, snapshotID, packageID, advisoryID, matcherVersion string, evidence []byte) error {
	if len(evidence) == 0 {
		evidence = []byte(`{}`)
	}
	_, err := s.pool.Exec(ctx, `
		INSERT INTO advisory_matches (snapshot_id, package_id, advisory_id, matcher_version, evidence)
		VALUES ($1, $2, $3, $4, $5::jsonb)
		ON CONFLICT (snapshot_id, package_id, advisory_id, matcher_version) DO UPDATE SET evidence = EXCLUDED.evidence
	`, snapshotID, packageID, advisoryID, matcherVersion, string(evidence))
	if err != nil {
		return fmt.Errorf("insert advisory match: %w", err)
	}
	return nil
}

// InsertLicenseFinding records one license policy observation.
func (s *Store) InsertLicenseFinding(ctx context.Context, snapshotID, packageID, license, expression, status, provenance string, evidence []byte) error {
	if len(evidence) == 0 {
		evidence = []byte(`{}`)
	}
	_, err := s.pool.Exec(ctx, `
		INSERT INTO license_findings (snapshot_id, package_id, license, expression, policy_status, provenance, evidence)
		VALUES ($1, $2, NULLIF($3, ''), NULLIF($4, ''), $5, $6, $7::jsonb)
	`, snapshotID, packageID, license, expression, status, provenance, string(evidence))
	if err != nil {
		return fmt.Errorf("insert license finding: %w", err)
	}
	return nil
}

// StoreSBOM saves a bounded SBOM artifact.
func (s *Store) StoreSBOM(ctx context.Context, organizationID, repositoryID, scanRunID, format, specVersion, digest string, size int64, content []byte) (string, error) {
	var id string
	err := s.pool.QueryRow(ctx, `
		INSERT INTO sbom_artifacts (organization_id, repository_id, scan_run_id, format, spec_version, digest, size_bytes, content)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		ON CONFLICT (scan_run_id, format) DO UPDATE
		SET spec_version = EXCLUDED.spec_version,
			digest = EXCLUDED.digest,
			size_bytes = EXCLUDED.size_bytes,
			content = EXCLUDED.content
		RETURNING id::text
	`, organizationID, repositoryID, scanRunID, format, specVersion, digest, size, content).Scan(&id)
	if err != nil {
		return "", fmt.Errorf("store SBOM: %w", err)
	}
	return id, nil
}

// ListDependencies returns packages from each repository's latest snapshot.
func (s *Store) ListDependencies(ctx context.Context, limit int, allowedRepositories []string) ([]DependencyRow, error) {
	if limit <= 0 || limit > 1000 {
		limit = 500
	}
	rows, err := s.pool.Query(ctx, `
		SELECT p.id::text, p.ecosystem, p.name, p.version, COALESCE(p.purl, ''), sp.scope, COALESCE(sp.source_file, ''), sp.direct
		FROM snapshot_packages sp
		JOIN packages p ON p.id = sp.package_id
		JOIN dependency_snapshots ds ON ds.id = sp.snapshot_id
		WHERE ds.id = (
			SELECT d2.id FROM dependency_snapshots d2
			WHERE d2.repository_id = ds.repository_id
			ORDER BY d2.created_at DESC
			LIMIT 1
		)
		AND ($2::text[] IS NULL OR ds.repository_id::text = ANY($2))
		ORDER BY p.ecosystem, p.name, p.version
		LIMIT $1
	`, limit, allowedRepositories)
	if err != nil {
		return nil, fmt.Errorf("list dependencies: %w", err)
	}
	defer rows.Close()
	var out []DependencyRow
	for rows.Next() {
		var row DependencyRow
		if err := rows.Scan(&row.ID, &row.Ecosystem, &row.Name, &row.Version, &row.PURL, &row.Scope, &row.SourceFile, &row.Direct); err != nil {
			return nil, fmt.Errorf("scan dependency: %w", err)
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

// ListSBOMs returns SBOM metadata without content.
func (s *Store) ListSBOMs(ctx context.Context, limit int, allowedRepositories []string) ([]SBOMRecord, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := s.pool.Query(ctx, `
		SELECT id::text, repository_id::text, format, spec_version, digest, size_bytes, created_at
		FROM sbom_artifacts
		WHERE ($2::text[] IS NULL OR repository_id::text = ANY($2))
		ORDER BY created_at DESC
		LIMIT $1
	`, limit, allowedRepositories)
	if err != nil {
		return nil, fmt.Errorf("list SBOMs: %w", err)
	}
	defer rows.Close()
	var out []SBOMRecord
	for rows.Next() {
		var row SBOMRecord
		if err := rows.Scan(&row.ID, &row.RepositoryID, &row.Format, &row.SpecVersion, &row.Digest, &row.SizeBytes, &row.CreatedAt); err != nil {
			return nil, fmt.Errorf("scan SBOM: %w", err)
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

// GetSBOM returns metadata and content.
func (s *Store) GetSBOM(ctx context.Context, id string) (SBOMRecord, []byte, error) {
	var row SBOMRecord
	var content []byte
	err := s.pool.QueryRow(ctx, `
		SELECT id::text, repository_id::text, format, spec_version, digest, size_bytes, created_at, content
		FROM sbom_artifacts
		WHERE id = $1
	`, id).Scan(&row.ID, &row.RepositoryID, &row.Format, &row.SpecVersion, &row.Digest, &row.SizeBytes, &row.CreatedAt, &content)
	if err != nil {
		return SBOMRecord{}, nil, fmt.Errorf("get SBOM: %w", err)
	}
	return row, content, nil
}

// ListLicenseFindings returns license policy observations.
func (s *Store) ListLicenseFindings(ctx context.Context, limit int, allowedRepositories []string) ([]LicenseRow, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := s.pool.Query(ctx, `
		SELECT lf.id::text, p.name, p.version, COALESCE(lf.license, ''), lf.policy_status, lf.provenance
		FROM license_findings lf
		JOIN packages p ON p.id = lf.package_id
		JOIN dependency_snapshots ds ON ds.id = lf.snapshot_id
		WHERE ($2::text[] IS NULL OR ds.repository_id::text = ANY($2))
		ORDER BY lf.created_at DESC
		LIMIT $1
	`, limit, allowedRepositories)
	if err != nil {
		return nil, fmt.Errorf("list license findings: %w", err)
	}
	defer rows.Close()
	var out []LicenseRow
	for rows.Next() {
		var row LicenseRow
		if err := rows.Scan(&row.ID, &row.Package, &row.Version, &row.License, &row.Status, &row.Provenance); err != nil {
			return nil, fmt.Errorf("scan license finding: %w", err)
		}
		out = append(out, row)
	}
	return out, rows.Err()
}
