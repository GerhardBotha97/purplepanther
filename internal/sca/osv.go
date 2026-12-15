package sca

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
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
	case "go", "gomod", "go modules":
		return "Go"
	case "cargo", "crates.io":
		return "crates.io"
	case "maven":
		return "Maven"
	case "nuget":
		return "NuGet"
	case "rubygems", "bundler":
		return "RubyGems"
	case "packagist", "composer":
		return "Packagist"
	default:
		return strings.TrimSpace(ecosystem)
	}
}

// OSVQueryForPackage builds a querybatch entry for a package/version pair.
func OSVQueryForPackage(ecosystem, name, version string) OSVQuery {
	var query OSVQuery
	query.Package.Ecosystem = OSVEcosystem(ecosystem)
	query.Package.Name = strings.TrimSpace(name)
	query.Version = strings.TrimSpace(version)
	return query
}

// OSVVulnerability is the subset of an OSV advisory used by PurplePanther.
type OSVVulnerability struct {
	ID       string   `json:"id"`
	Summary  string   `json:"summary"`
	Details  string   `json:"details"`
	Aliases  []string `json:"aliases,omitempty"`
	Severity []struct {
		Type  string `json:"type"`
		Score string `json:"score"`
	} `json:"severity,omitempty"`
	Published string `json:"published,omitempty"`
	Modified  string `json:"modified,omitempty"`
	Withdrawn string `json:"withdrawn,omitempty"`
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
