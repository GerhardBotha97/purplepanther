package worker

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/purplepanther/purplepanther/internal/sca"
	"github.com/purplepanther/purplepanther/internal/scanapi"
	"github.com/purplepanther/purplepanther/internal/scanner"
	scanremote "github.com/purplepanther/purplepanther/internal/scanner/remote"
)

const workerOSVFixture = `{
  "results": [
    {
      "source": {"path": "/workspace/package-lock.json", "type": "lockfile"},
      "packages": [
        {
          "package": {"name": "lodash", "version": "4.17.20", "ecosystem": "npm", "purl": "pkg:npm/lodash@4.17.20"},
          "vulnerabilities": [{
            "id": "GHSA-test-lodash",
            "summary": "Prototype pollution",
            "details": "Crafted paths can mutate prototypes.",
            "aliases": ["CVE-2021-23337"],
            "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
            "affected": [{
              "package": {"ecosystem": "npm", "name": "lodash"},
              "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}]
            }]
          }]
        }
      ]
    }
  ],
  "experimental_config": {"licenses": {"summary": false, "allowlist": []}}
}`

func TestRunOSVScannerRunnerMergesMatchesAndMetadata(t *testing.T) {
	workspace := t.TempDir()
	if err := os.WriteFile(filepath.Join(workspace, "package-lock.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	parsed, err := sca.ParseOSVScannerJSON([]byte(workerOSVFixture), "/workspace")
	if err != nil {
		t.Fatal(err)
	}
	findings := []scanner.Finding{}
	for _, finding := range parsed.Findings {
		findings = append(findings, finding.ToFinding())
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer token" {
			t.Errorf("missing auth header")
		}
		if err := r.ParseMultipartForm(16 << 20); err != nil {
			t.Errorf("parse multipart: %v", err)
			return
		}
		var spec scanapi.Spec
		if err := json.Unmarshal([]byte(r.FormValue("spec")), &spec); err != nil {
			t.Errorf("decode spec: %v", err)
			return
		}
		if spec.Scanner != scanapi.ScannerOSV {
			t.Errorf("scanner = %q", spec.Scanner)
		}
		file, _, err := r.FormFile("workspace")
		if err != nil {
			t.Errorf("missing workspace: %v", err)
			return
		}
		_, _ = io.Copy(io.Discard, file)
		_ = file.Close()
		_ = json.NewEncoder(w).Encode(scanapi.Result{
			Scanner:        scanapi.ScannerOSV,
			Outcome:        scanapi.OutcomeComplete,
			Findings:       findings,
			Packages:       parsed.Packages,
			Coverage:       scanner.Coverage{Status: "complete", FilesScanned: len(parsed.Files)},
			DurationMS:     37,
			ScannerVersion: "2.7.1",
		})
	}))
	defer server.Close()

	w := &worker{opts: Options{
		OSVScannerMode: "runner",
		ScanRunner:     scanremote.NewClient(server.URL, "token", 0),
	}}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	osvFindings, meta := w.runOSVScanner(context.Background(), log, workspace)
	if meta.Mode != "runner" || meta.Outcome != "complete" || meta.ScannerVersion != "2.7.1" || meta.DurationMS != 37 || meta.CoverageStatus != "complete" {
		t.Fatalf("unexpected metadata: %+v", meta)
	}
	if len(osvFindings) != 1 || osvFindings[0].ID != "GHSA-test-lodash" || osvFindings[0].FixedVersion != "4.17.21" {
		t.Fatalf("unexpected findings: %+v", osvFindings)
	}

	inventory := sca.Inventory{Packages: []sca.Package{{
		Ecosystem: "npm", Name: "lodash", Version: "4.17.20", PURL: "pkg:npm/lodash@4.17.20",
		License: "MIT", Scope: "production", SourceFile: "package-lock.json", Direct: true,
	}}}
	mergedInventory, matches := mergeOSVScannerFindings(inventory, osvFindings)
	if len(mergedInventory.Packages) != 1 || len(matches) != 1 {
		t.Fatalf("unexpected merged data: packages=%+v matches=%+v", mergedInventory.Packages, matches)
	}
	match := matches[0]
	if match.MatcherVersion != "osv-scanner-v1" || match.Advisory.ID != "GHSA-test-lodash" || match.Advisory.FixedVersion != "4.17.21" || match.Package.License != "MIT" {
		t.Fatalf("unexpected match: %+v", match)
	}

	// An existing fixture match for the same advisory/package is enriched
	// instead of duplicated.
	existing := []sca.AdvisoryMatch{{
		Advisory: sca.Advisory{ID: "GHSA-test-lodash", Severity: "high", Ecosystem: "npm", Package: "lodash"},
		Package:  match.Package,
	}}
	combined := mergeAdvisoryMatches(existing, matches)
	if len(combined) != 1 || combined[0].Advisory.FixedVersion != "4.17.21" || combined[0].Advisory.Severity != "high" {
		t.Fatalf("unexpected merged advisory matches: %+v", combined)
	}

	// A package not present in the local parser inventory is added.
	extraInventory, extraMatches := mergeOSVScannerFindings(
		sca.Inventory{Packages: []sca.Package{}},
		[]sca.OSVScannerFinding{{
			ID: "GHSA-maven", Summary: "Maven issue", Severity: "medium",
			Package:    sca.Package{Ecosystem: "Maven", Name: "org.example:demo", Version: "1.0.0", PURL: "pkg:maven/org.example/demo@1.0.0"},
			SourceFile: "pom.xml",
		}},
	)
	if len(extraInventory.Packages) != 1 || len(extraMatches) != 1 || extraInventory.Packages[0].SourceFile != "pom.xml" {
		t.Fatalf("unexpected extra package merge: %+v %+v", extraInventory, extraMatches)
	}
}

func TestRunOSVScannerLocalCommandMetadata(t *testing.T) {
	dbDir := t.TempDir()
	workspace := t.TempDir()
	fixturePath := filepath.Join(workspace, "fixture.json")
	if err := os.WriteFile(fixturePath, []byte(workerOSVFixture), 0o600); err != nil {
		t.Fatal(err)
	}
	binDir := t.TempDir()
	binary := filepath.Join(binDir, "osv-scanner")
	script := `#!/bin/sh
if [ "$1" = "--version" ]; then
  echo "osv-scanner version: 2.7.1"
  exit 0
fi
if [ "$OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY" != "$EXPECTED_OSV_DB" ]; then
  echo "missing local db env" >&2
  exit 7
fi
cat "$OSV_FIXTURE"
exit 1
`
	if err := os.WriteFile(binary, []byte(script), 0o750); err != nil {
		t.Fatal(err)
	}
	t.Setenv("EXPECTED_OSV_DB", dbDir)
	t.Setenv("OSV_FIXTURE", fixturePath)
	w := &worker{opts: Options{
		OSVScannerMode:    "local",
		OSVScannerBinary:  binary,
		OSVScannerTimeout: 5 * time.Second,
		OSVDatabaseDir:    dbDir,
	}}
	findings, meta := w.runOSVScanner(context.Background(), slog.New(slog.NewTextHandler(io.Discard, nil)), workspace)
	if meta.Mode != "local" || meta.Outcome != "complete" || meta.ScannerVersion != "2.7.1" || len(findings) != 1 {
		t.Fatalf("unexpected local OSV result: meta=%+v findings=%+v", meta, findings)
	}

	w = &worker{opts: Options{OSVScannerMode: "local", OSVScannerBinary: filepath.Join(binDir, "missing")}}
	_, meta = w.runOSVScanner(context.Background(), slog.New(slog.NewTextHandler(io.Discard, nil)), workspace)
	if meta.Outcome != "error" || meta.CoverageStatus != "incomplete" || !strings.Contains(strings.Join(meta.Limitations, " "), "binary unavailable") {
		t.Fatalf("unexpected missing binary metadata: %+v", meta)
	}

	disabled := &worker{opts: Options{OSVScannerMode: "disabled"}}
	_, meta = disabled.runOSVScanner(context.Background(), slog.New(slog.NewTextHandler(io.Discard, nil)), workspace)
	if meta.Mode != "disabled" || meta.Outcome != "disabled" {
		t.Fatalf("unexpected disabled metadata: %+v", meta)
	}
}

func TestMissingOSVDatabaseEcosystems(t *testing.T) {
	dir := t.TempDir()
	inventory := sca.Inventory{Packages: []sca.Package{
		{Ecosystem: "npm", Name: "lodash", Version: "4.17.20"},
		{Ecosystem: "PyPI", Name: "requests", Version: "2.25.0"},
		{Ecosystem: "Go", Name: "example", Version: "1.0.0"},
		{Ecosystem: "Go", Name: "other", Version: "1.0.0"},
	}}
	missing := missingOSVDatabaseEcosystems(dir, inventory)
	if strings.Join(missing, ",") != "Go,PyPI,npm" {
		t.Fatalf("missing = %v, want Go,PyPI,npm", missing)
	}
	if err := os.MkdirAll(filepath.Join(dir, "osv-scalibr", "npm"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "osv-scalibr", "npm", "all.zip"), []byte("x"), 0o640); err != nil {
		t.Fatal(err)
	}
	missing = missingOSVDatabaseEcosystems(dir, inventory)
	if strings.Join(missing, ",") != "Go,PyPI" {
		t.Fatalf("after npm seed missing = %v, want Go,PyPI", missing)
	}
	if got := missingOSVDatabaseEcosystems("", inventory); len(got) != 0 {
		t.Fatalf("empty dir should not enqueue: %v", got)
	}
}

func TestSyncOSVOfflineDatabasesDerivesEcosystems(t *testing.T) {
	var archive bytes.Buffer
	zipWriter := zip.NewWriter(&archive)
	file, err := zipWriter.Create("GHSA-test.json")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = file.Write([]byte(`{"id":"GHSA-test"}`))
	if err := zipWriter.Close(); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(archive.Bytes())
	}))
	defer server.Close()
	w := &worker{opts: Options{
		OSVScannerMode:     "runner",
		OSVDatabaseDir:     t.TempDir(),
		OSVDatabaseURL:     server.URL,
		OSVDatabaseTimeout: 5 * time.Second,
	}}
	stats, err := w.syncOSVOfflineDatabases(context.Background(), slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
	if err != nil || stats["enabled"] != true {
		t.Fatalf("unexpected disabled derivation stats: %+v err=%v", stats, err)
	}
	// Configured ecosystems drive downloads even before inventory exists.
	w.opts.OSVDatabaseEcosystems = "npm"
	stats, err = w.syncOSVOfflineDatabases(context.Background(), slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
	if err != nil {
		t.Fatal(err)
	}
	if stats["downloaded"] != 1 {
		t.Fatalf("unexpected sync stats: %+v", stats)
	}
}
