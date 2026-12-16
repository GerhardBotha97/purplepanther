package sca

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// OSVQuery describes one package version query for OSV's querybatch endpoint.
type OSVQuery struct {
	Package struct {
		Ecosystem string `json:"ecosystem"`
		Name      string `json:"name"`
	} `json:"package"`
	Version string `json:"version"`
}

// OSVEcosystem maps PurplePanther inventory ecosystems to OSV ecosystem names.
func OSVEcosystem(ecosystem string) string {
	switch strings.ToLower(strings.TrimSpace(ecosystem)) {
	case "npm":
		return "npm"
	case "pypi", "pip":
		return "PyPI"
	case "go", "gomod", "go modules", "golang":
		return "Go"
	case "cargo", "crates.io":
		return "crates.io"
	case "maven", "gradle":
		return "Maven"
	case "nuget", "dotnet":
		return "NuGet"
	case "rubygems", "bundler", "gem":
		return "RubyGems"
	case "packagist", "composer":
		return "Packagist"
	case "pub", "dart":
		return "Pub"
	case "swifturl", "swiftpm", "swift":
		return "SwiftURL"
	case "hex", "elixir":
		return "Hex"
	case "hackage", "haskell":
		return "Hackage"
	default:
		return strings.TrimSpace(ecosystem)
	}
}

// NormalizeOSVPackageName applies OSV naming normalization for the ecosystem.
func NormalizeOSVPackageName(ecosystem, name string) string {
	name = strings.TrimSpace(name)
	switch OSVEcosystem(ecosystem) {
	case "PyPI":
		return normalizePyPI(name)
	case "Maven":
		return name
	default:
		return name
	}
}

// OSVQueryForPackage builds a querybatch entry for a package/version pair.
func OSVQueryForPackage(ecosystem, name, version string) OSVQuery {
	var query OSVQuery
	query.Package.Ecosystem = OSVEcosystem(ecosystem)
	query.Package.Name = NormalizeOSVPackageName(ecosystem, name)
	query.Version = strings.TrimSpace(version)
	return query
}

// OSVPackage is the package identifier embedded in OSV affected entries.
type OSVPackage struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	PURL      string `json:"purl,omitempty"`
}

// OSVEvent is one range event in an OSV affected entry.
type OSVEvent struct {
	Introduced   string `json:"introduced,omitempty"`
	Fixed        string `json:"fixed,omitempty"`
	LastAffected string `json:"last_affected,omitempty"`
	Limit        string `json:"limit,omitempty"`
}

// OSVRange is one affected range in an OSV affected entry.
type OSVRange struct {
	Type   string     `json:"type"`
	Events []OSVEvent `json:"events"`
}

// OSVAffected is one affected package entry in an OSV vulnerability.
type OSVAffected struct {
	Package  OSVPackage `json:"package"`
	Ranges   []OSVRange `json:"ranges,omitempty"`
	Versions []string   `json:"versions,omitempty"`
}

// OSVVulnerability is the subset of an OSV advisory used by PurplePanther.
type OSVVulnerability struct {
	ID               string         `json:"id"`
	Summary          string         `json:"summary"`
	Details          string         `json:"details"`
	Aliases          []string       `json:"aliases,omitempty"`
	Severity         []OSVSeverity  `json:"severity,omitempty"`
	Affected         []OSVAffected  `json:"affected,omitempty"`
	DatabaseSpecific map[string]any `json:"database_specific,omitempty"`
	Published        string         `json:"published,omitempty"`
	Modified         string         `json:"modified,omitempty"`
	Withdrawn        string         `json:"withdrawn,omitempty"`
}

// NormalizedOSVAdvisory is a flattened OSV advisory ready for persistence.
type NormalizedOSVAdvisory struct {
	ID         string
	Summary    string
	Details    string
	Aliases    []byte
	Severity   []byte
	Affected   []byte
	ModifiedAt string
	RawDigest  string
}

// FixedVersionForQuery derives the nearest fixed version from an advisory's
// affected ranges for the queried package context.
func FixedVersionForQuery(vuln OSVVulnerability, ecosystem, name, version string) string {
	targetEcosystem := OSVEcosystem(ecosystem)
	targetName := NormalizeOSVPackageName(ecosystem, name)
	version = strings.TrimSpace(version)
	candidate := ""
	for _, affected := range vuln.Affected {
		if affected.Package.Name == "" {
			continue
		}
		affectedEcosystem := OSVEcosystem(affected.Package.Ecosystem)
		if affectedEcosystem != "" && affectedEcosystem != targetEcosystem {
			continue
		}
		affectedName := NormalizeOSVPackageName(affected.Package.Ecosystem, affected.Package.Name)
		if affectedName != targetName {
			continue
		}
		for _, affectedRange := range affected.Ranges {
			introduced := ""
			for _, event := range affectedRange.Events {
				if value := strings.TrimSpace(event.Introduced); value != "" {
					introduced = value
				}
				fixed := strings.TrimSpace(event.Fixed)
				if fixed == "" {
					continue
				}
				if version == "" {
					if candidate == "" {
						candidate = fixed
					}
					continue
				}
				// Select the fixed event in the range whose introduced bound
				// is at or before the queried version and whose fixed bound is
				// strictly after it.
				if introduced != "" && introduced != "0" && compareOSVVersions(version, introduced) < 0 {
					continue
				}
				if compareOSVVersions(fixed, version) <= 0 {
					continue
				}
				if candidate == "" || compareOSVVersions(fixed, candidate) < 0 {
					candidate = fixed
				}
			}
		}
	}
	return candidate
}

// compareOSVVersions provides a deterministic order for common version
// formats (numeric dotted segments with optional leading v/prerelease suffix).
func compareOSVVersions(a, b string) int {
	normalize := func(value string) ([]string, string) {
		value = strings.TrimSpace(strings.TrimPrefix(strings.ToLower(value), "v"))
		pre := ""
		if index := strings.IndexAny(value, "-+"); index >= 0 {
			pre = value[index+1:]
			value = value[:index]
		}
		return strings.Split(value, "."), pre
	}
	partsA, preA := normalize(a)
	partsB, preB := normalize(b)
	maxParts := len(partsA)
	if len(partsB) > maxParts {
		maxParts = len(partsB)
	}
	for i := 0; i < maxParts; i++ {
		segmentA, segmentB := "0", "0"
		if i < len(partsA) {
			segmentA = partsA[i]
		}
		if i < len(partsB) {
			segmentB = partsB[i]
		}
		if segmentA == segmentB {
			continue
		}
		numA, errA := strconv.Atoi(leadingDigits(segmentA))
		numB, errB := strconv.Atoi(leadingDigits(segmentB))
		if errA == nil && errB == nil && leadingDigits(segmentA) != "" && leadingDigits(segmentB) != "" {
			if numA != numB {
				if numA < numB {
					return -1
				}
				return 1
			}
			continue
		}
		if segmentA < segmentB {
			return -1
		}
		return 1
	}
	if preA == preB {
		return 0
	}
	if preA == "" {
		return 1
	}
	if preB == "" {
		return -1
	}
	if preA < preB {
		return -1
	}
	return 1
}

func leadingDigits(value string) string {
	end := 0
	for end < len(value) && value[end] >= '0' && value[end] <= '9' {
		end++
	}
	return value[:end]
}

// NormalizeOSVResults flattens querybatch results into deduplicated advisory
// records keyed by OSV id, including the ecosystem/name/version context that
// produced each hit plus any fixed version carried by OSV ranges.
func NormalizeOSVResults(queries []OSVQuery, results []OSVResult) []NormalizedOSVAdvisory {
	seen := map[string]NormalizedOSVAdvisory{}
	order := []string{}
	for index, result := range results {
		query := OSVQuery{}
		if index < len(queries) {
			query = queries[index]
		}
		for _, vuln := range result.Vulns {
			if vuln.ID == "" {
				continue
			}
			record, exists := seen[vuln.ID]
			if !exists {
				aliases, _ := json.Marshal(vuln.Aliases)
				severity, _ := json.Marshal(vuln.Severity)
				record = NormalizedOSVAdvisory{
					ID: vuln.ID, Summary: vuln.Summary, Details: vuln.Details,
					Aliases: aliases, Severity: severity, Affected: []byte(`[]`),
					ModifiedAt: vuln.Modified, RawDigest: vuln.ID + ":" + vuln.Modified,
				}
				order = append(order, vuln.ID)
			} else {
				// Keep the newest metadata when the same advisory is returned
				// for multiple packages/ranges.
				if vuln.Summary != "" {
					record.Summary = vuln.Summary
				}
				if vuln.Details != "" {
					record.Details = vuln.Details
				}
				if len(vuln.Aliases) > 0 {
					record.Aliases, _ = json.Marshal(vuln.Aliases)
				}
				if len(vuln.Severity) > 0 {
					record.Severity, _ = json.Marshal(vuln.Severity)
				}
				if vuln.Modified != "" {
					record.ModifiedAt = vuln.Modified
					record.RawDigest = vuln.ID + ":" + vuln.Modified
				}
			}
			var affected []map[string]any
			_ = json.Unmarshal(record.Affected, &affected)
			entry := map[string]any{
				"ecosystem": query.Package.Ecosystem,
				"package":   NormalizeOSVPackageName(query.Package.Ecosystem, query.Package.Name),
				"version":   query.Version,
			}
			if fixed := FixedVersionForQuery(vuln, query.Package.Ecosystem, query.Package.Name, query.Version); fixed != "" {
				entry["fixed_version"] = fixed
			}
			key := fmt.Sprintf("%v|%v|%v|%v", entry["ecosystem"], entry["package"], entry["version"], entry["fixed_version"])
			duplicate := false
			for _, existing := range affected {
				existingKey := fmt.Sprintf("%v|%v|%v|%v", existing["ecosystem"], existing["package"], existing["version"], existing["fixed_version"])
				if existingKey == key {
					duplicate = true
					break
				}
			}
			if !duplicate {
				affected = append(affected, entry)
			}
			record.Affected, _ = json.Marshal(affected)
			seen[vuln.ID] = record
		}
	}
	out := make([]NormalizedOSVAdvisory, 0, len(order))
	for _, id := range order {
		out = append(out, seen[id])
	}
	return out
}

// MergeNormalizedOSVAdvisories merges normalized advisories across batches,
// preserving all affected contexts and keeping the latest advisory metadata.
func MergeNormalizedOSVAdvisories(existing, incoming []NormalizedOSVAdvisory) []NormalizedOSVAdvisory {
	if len(existing) == 0 {
		return append([]NormalizedOSVAdvisory(nil), incoming...)
	}
	out := append([]NormalizedOSVAdvisory(nil), existing...)
	index := make(map[string]int, len(out))
	for i, record := range out {
		index[record.ID] = i
	}
	for _, record := range incoming {
		if record.ID == "" {
			continue
		}
		position, ok := index[record.ID]
		if !ok {
			index[record.ID] = len(out)
			out = append(out, record)
			continue
		}
		current := out[position]
		if record.Summary != "" {
			current.Summary = record.Summary
		}
		if record.Details != "" {
			current.Details = record.Details
		}
		if len(record.Aliases) > 0 {
			current.Aliases = record.Aliases
		}
		if len(record.Severity) > 0 {
			current.Severity = record.Severity
		}
		if record.ModifiedAt != "" {
			current.ModifiedAt = record.ModifiedAt
		}
		if record.RawDigest != "" {
			current.RawDigest = record.RawDigest
		}
		var existingAffected, incomingAffected []map[string]any
		_ = json.Unmarshal(current.Affected, &existingAffected)
		_ = json.Unmarshal(record.Affected, &incomingAffected)
		seen := make(map[string]bool, len(existingAffected))
		for _, item := range existingAffected {
			seen[fmt.Sprintf("%v|%v|%v|%v", item["ecosystem"], item["package"], item["version"], item["fixed_version"])] = true
		}
		for _, item := range incomingAffected {
			key := fmt.Sprintf("%v|%v|%v|%v", item["ecosystem"], item["package"], item["version"], item["fixed_version"])
			if !seen[key] {
				seen[key] = true
				existingAffected = append(existingAffected, item)
			}
		}
		current.Affected, _ = json.Marshal(existingAffected)
		out[position] = current
	}
	return out
}

// OSVResult is one result entry in an OSV querybatch response.
type OSVResult struct {
	Vulns []OSVVulnerability `json:"vulns,omitempty"`
}

// OSVClient is a bounded client for OSV's outbound HTTPS API.
type OSVClient struct {
	BaseURL    string
	HTTPClient *http.Client
	MaxBody    int64
}

// NewOSVClient creates a client with conservative transport defaults.
func NewOSVClient(baseURL string) *OSVClient {
	if strings.TrimSpace(baseURL) == "" {
		baseURL = "https://api.osv.dev"
	}
	return &OSVClient{
		BaseURL: strings.TrimRight(baseURL, "/"),
		HTTPClient: &http.Client{
			Timeout: 30 * time.Second,
		},
		MaxBody: 16 << 20,
	}
}

// QueryBatch queries multiple package versions in one request. Order matches
// the input queries.
func (c *OSVClient) QueryBatch(ctx context.Context, queries []OSVQuery) ([]OSVResult, error) {
	if len(queries) == 0 {
		return nil, nil
	}
	if len(queries) > 1000 {
		return nil, fmt.Errorf("osv querybatch accepts at most 1000 queries, got %d", len(queries))
	}
	body, err := json.Marshal(map[string]any{"queries": queries})
	if err != nil {
		return nil, fmt.Errorf("encode osv querybatch: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+"/v1/querybatch", bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("create osv request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "purplepanther-osv-sync/1")
	client := c.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("query osv: %w", err)
	}
	defer resp.Body.Close()
	limit := c.MaxBody
	if limit <= 0 {
		limit = 16 << 20
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, fmt.Errorf("read osv response: %w", err)
	}
	if int64(len(raw)) > limit {
		return nil, fmt.Errorf("osv response exceeded %d bytes", limit)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("osv API %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var decoded struct {
		Results []OSVResult `json:"results"`
	}
	if err := json.Unmarshal(raw, &decoded); err != nil {
		return nil, fmt.Errorf("decode osv response: %w", err)
	}
	if len(decoded.Results) != len(queries) {
		return nil, fmt.Errorf("osv returned %d results for %d queries", len(decoded.Results), len(queries))
	}
	return decoded.Results, nil
}
