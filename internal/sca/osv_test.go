package sca

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestOSVQueryBatch(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/querybatch" || r.Method != http.MethodPost {
			t.Fatalf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		var body struct {
			Queries []OSVQuery `json:"queries"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		if len(body.Queries) != 1 || body.Queries[0].Package.Name != "lodash" || body.Queries[0].Version != "4.17.20" {
			t.Fatalf("unexpected queries: %+v", body.Queries)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"results":[{"vulns":[{"id":"GHSA-test","summary":"Prototype pollution","aliases":["CVE-2020-0000"]}]}]}`))
	}))
	defer server.Close()
	client := NewOSVClient(server.URL)
	var query OSVQuery
	query.Package.Ecosystem = "npm"
	query.Package.Name = "lodash"
	query.Version = "4.17.20"
	results, err := client.QueryBatch(context.Background(), []OSVQuery{query})
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 || len(results[0].Vulns) != 1 || results[0].Vulns[0].ID != "GHSA-test" {
		t.Fatalf("unexpected results: %+v", results)
	}
}

func TestOSVQueryForPackage(t *testing.T) {
	cases := map[string]string{
		"npm": "npm", "PyPI": "PyPI", "pip": "PyPI", "Go": "Go",
		"crates.io": "crates.io", "nuget": "NuGet", "unknown-eco": "unknown-eco",
	}
	for input, want := range cases {
		if got := OSVEcosystem(input); got != want {
			t.Errorf("OSVEcosystem(%q) = %q, want %q", input, got, want)
		}
	}
	query := OSVQueryForPackage("pip", " requests ", "2.31.0")
	if query.Package.Ecosystem != "PyPI" || query.Package.Name != "requests" || query.Version != "2.31.0" {
		t.Fatalf("unexpected query: %+v", query)
	}
}

func TestNormalizeOSVResultsDeduplicates(t *testing.T) {
	queries := []OSVQuery{OSVQueryForPackage("npm", "lodash", "4.17.20"), OSVQueryForPackage("npm", "lodash", "4.17.19")}
	results := []OSVResult{
		{Vulns: []OSVVulnerability{{ID: "GHSA-1", Summary: "one", Aliases: []string{"CVE-1"}}}},
		{Vulns: []OSVVulnerability{{ID: "GHSA-1", Summary: "one"}, {ID: "GHSA-2", Summary: "two"}}},
	}
	advisories := NormalizeOSVResults(queries, results)
	if len(advisories) != 2 || advisories[0].ID != "GHSA-1" || advisories[1].ID != "GHSA-2" {
		t.Fatalf("unexpected advisories: %+v", advisories)
	}
	var affected []map[string]any
	if err := json.Unmarshal(advisories[0].Affected, &affected); err != nil || len(affected) != 2 {
		t.Fatalf("expected two merged affected contexts: %s err=%v", advisories[0].Affected, err)
	}
}

func TestNormalizeOSVResultsExtractsFixedVersionAndMergesBatches(t *testing.T) {
	queries := []OSVQuery{
		OSVQueryForPackage("npm", "lodash", "4.17.20"),
		OSVQueryForPackage("npm", "lodash", "4.17.19"),
	}
	advisory := OSVVulnerability{
		ID:      "GHSA-merge",
		Summary: "Prototype pollution",
		Aliases: []string{"CVE-2020-0001"},
		Severity: []OSVSeverity{
			{Type: "CVSS_V3", Score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
		},
		Affected: []OSVAffected{{
			Package: OSVPackage{Ecosystem: "npm", Name: "lodash", PURL: "pkg:npm/lodash"},
			Ranges: []OSVRange{{
				Type: "SEMVER",
				Events: []OSVEvent{
					{Introduced: "0"},
					{Fixed: "4.17.21"},
				},
			}},
		}},
		Modified: "2026-01-01T00:00:00Z",
	}
	first := NormalizeOSVResults(queries[:1], []OSVResult{{Vulns: []OSVVulnerability{advisory}}})
	second := NormalizeOSVResults(queries[1:], []OSVResult{{Vulns: []OSVVulnerability{advisory}}})
	merged := MergeNormalizedOSVAdvisories(first, second)
	if len(merged) != 1 {
		t.Fatalf("expected merged advisory, got %d", len(merged))
	}
	var affected []map[string]any
	if err := json.Unmarshal(merged[0].Affected, &affected); err != nil {
		t.Fatal(err)
	}
	if len(affected) != 2 {
		t.Fatalf("expected both affected contexts, got %s", merged[0].Affected)
	}
	for _, item := range affected {
		if item["fixed_version"] != "4.17.21" {
			t.Fatalf("fixed_version missing in affected context: %+v", item)
		}
	}
	if OSVSeverityLabel(merged[0].Severity) != "critical" {
		t.Fatalf("severity = %q, want critical", OSVSeverityLabel(merged[0].Severity))
	}
}

func TestFixedVersionForQuerySelectsNearestFixedRange(t *testing.T) {
	advisory := OSVVulnerability{
		ID: "GHSA-multi-range",
		Affected: []OSVAffected{{
			Package: OSVPackage{Ecosystem: "npm", Name: "example"},
			Ranges: []OSVRange{{
				Type: "SEMVER",
				Events: []OSVEvent{
					{Introduced: "0"}, {Fixed: "1.2.0"},
					{Introduced: "2.0.0"}, {Fixed: "2.1.0"},
				},
			}},
		}},
	}
	if got := FixedVersionForQuery(advisory, "npm", "example", "1.1.0"); got != "1.2.0" {
		t.Fatalf("fixed for 1.1.0 = %q, want 1.2.0", got)
	}
	if got := FixedVersionForQuery(advisory, "npm", "example", "2.0.5"); got != "2.1.0" {
		t.Fatalf("fixed for 2.0.5 = %q, want 2.1.0", got)
	}
	if got := FixedVersionForQuery(advisory, "npm", "example", "2.5.0"); got != "" {
		t.Fatalf("fixed for unaffected 2.5.0 = %q, want empty", got)
	}
}

func TestOSVEcosystemMappingsBroadened(t *testing.T) {
	cases := map[string]string{
		"gradle": "Maven", "dotnet": "NuGet", "swiftpm": "SwiftURL",
		"dart": "Pub", "elixir": "Hex", "haskell": "Hackage",
	}
	for input, want := range cases {
		if got := OSVEcosystem(input); got != want {
			t.Errorf("OSVEcosystem(%q) = %q, want %q", input, got, want)
		}
	}
	if got := NormalizeOSVPackageName("PyPI", "PyYAML"); got != "pyyaml" {
		t.Fatalf("PyPI normalization = %q", got)
	}
}

func TestOSVQueryBatchValidatesCount(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"results":[]}`))
	}))
	defer server.Close()
	query := OSVQuery{}
	if _, err := NewOSVClient(server.URL).QueryBatch(context.Background(), []OSVQuery{query}); err == nil {
		t.Fatal("expected result-count mismatch error")
	}
}
