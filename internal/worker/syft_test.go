package worker

import (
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

	"github.com/purplepanther/purplepanther/internal/sca"
	"github.com/purplepanther/purplepanther/internal/scanapi"
	"github.com/purplepanther/purplepanther/internal/scanner"
	scanremote "github.com/purplepanther/purplepanther/internal/scanner/remote"
)

const syftFixtureJSON = `{"artifacts":[
	{"id":"1","name":"lodash","version":"4.17.20","type":"npm","purl":"pkg:npm/lodash@4.17.20","licenses":[{"value":"MIT"}]},
	{"id":"2","name":"requests","version":"2.31.0","type":"python","purl":"pkg:pypi/requests@2.31.0","licenses":[{"value":"Apache-2.0"}]}
],"descriptor":{"name":"syft","version":"1.57.2"}}`

func TestMergeSyftPackages(t *testing.T) {
	inventory := sca.Inventory{Packages: []sca.Package{
		{Ecosystem: "PyPI", Name: "requests", Version: "2.31.0", Scope: "runtime", SourceFile: "requirements.txt"},
	}}
	merged := mergeSyftPackages(inventory, []sca.Package{
		{Ecosystem: "PyPI", Name: "requests", Version: "2.31.0", License: "Apache-2.0", PURL: "pkg:pypi/requests@2.31.0", SourceFile: "syft"},
		{Ecosystem: "npm", Name: "lodash", Version: "4.17.20", License: "MIT", SourceFile: "syft"},
		{Ecosystem: "npm", Name: "lodash", Version: "4.17.20", License: "MIT", SourceFile: "syft"},
	})
	if len(merged.Packages) != 2 {
		t.Fatalf("packages = %d, want 2", len(merged.Packages))
	}
	if merged.Packages[0].License != "Apache-2.0" || merged.Packages[0].SourceFile != "requirements.txt" {
		t.Fatalf("existing package not enriched in place: %+v", merged.Packages[0])
	}
	if merged.Packages[1].Name != "lodash" {
		t.Fatalf("unexpected appended package: %+v", merged.Packages[1])
	}
}

func syftTestWorker(mode string) *worker {
	return &worker{opts: Options{SyftMode: mode}}
}

func TestSyftLocalAndRunnerParity(t *testing.T) {
	workspace := t.TempDir()
	if err := os.WriteFile(filepath.Join(workspace, "package.json"), []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	binDir := t.TempDir()
	binary := filepath.Join(binDir, "syft")
	script := "#!/bin/sh\ncat <<'JSON'\n" + syftFixtureJSON + "\nJSON\n"
	if err := os.WriteFile(binary, []byte(script), 0o750); err != nil {
		t.Fatal(err)
	}
	baseInventory := sca.Inventory{
		Packages: []sca.Package{{Ecosystem: "PyPI", Name: "requests", Version: "2.31.0", Scope: "runtime", SourceFile: "requirements.txt"}},
		Files:    []string{"requirements.txt"},
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	localWorker := &worker{opts: Options{SyftMode: "local", SyftBinary: binary}}
	localResult := localWorker.enrichInventoryWithSyft(context.Background(), log, baseInventory, workspace)
	if len(localResult.Packages) != 2 || len(localResult.Limitations) != 0 {
		t.Fatalf("unexpected local enrichment: %+v", localResult)
	}
	if localResult.Packages[0].License != "Apache-2.0" || localResult.Packages[1].Name != "lodash" {
		t.Fatalf("local merge did not enrich/append: %+v", localResult.Packages)
	}
	if !containsFile(localResult.Files, "syft.json") {
		t.Fatalf("local syft file marker missing: %v", localResult.Files)
	}

	packages, err := sca.ParseSyftJSON([]byte(syftFixtureJSON), "syft")
	if err != nil {
		t.Fatal(err)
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
		if spec.Scanner != scanapi.ScannerSyft {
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
			Scanner:        scanapi.ScannerSyft,
			Outcome:        scanapi.OutcomeComplete,
			Packages:       packages,
			Coverage:       scanner.Coverage{Status: "complete"},
			ScannerVersion: "1.57.2",
		})
	}))
	defer server.Close()

	runnerWorker := &worker{opts: Options{
		SyftMode:   "runner",
		ScanRunner: scanremote.NewClient(server.URL, "token", 0),
	}}
	runnerResult := runnerWorker.enrichInventoryWithSyft(context.Background(), log, baseInventory, workspace)
	if len(runnerResult.Packages) != len(localResult.Packages) || len(runnerResult.Limitations) != 0 {
		t.Fatalf("unexpected runner enrichment: %+v", runnerResult)
	}
	for i := range localResult.Packages {
		if localResult.Packages[i] != runnerResult.Packages[i] {
			t.Fatalf("package %d differs\nlocal:  %+v\nrunner: %+v", i, localResult.Packages[i], runnerResult.Packages[i])
		}
	}
	if !containsFile(runnerResult.Files, "syft.json") {
		t.Fatalf("runner syft file marker missing: %v", runnerResult.Files)
	}
}

func TestSyftDisabledModeDoesNotRunBinary(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "ran")
	binary := filepath.Join(t.TempDir(), "syft")
	script := "#!/bin/sh\necho ran > \"" + marker + "\"\n"
	if err := os.WriteFile(binary, []byte(script), 0o750); err != nil {
		t.Fatal(err)
	}
	inventory := sca.Inventory{Files: []string{"go.mod"}}
	w := &worker{opts: Options{SyftMode: "disabled", SyftBinary: binary}}
	result := w.enrichInventoryWithSyft(context.Background(), slog.New(slog.NewTextHandler(io.Discard, nil)), inventory, t.TempDir())
	if len(result.Packages) != 0 || len(result.Limitations) != 0 || containsFile(result.Files, "syft.json") {
		t.Fatalf("disabled mode changed inventory: %+v", result)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("disabled mode executed syft binary")
	}
}

func TestSyftRunnerOutageReportsIncompleteCoverage(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer server.Close()
	workspace := t.TempDir()
	if err := os.WriteFile(filepath.Join(workspace, "go.mod"), []byte("module example\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	inventory := sca.Inventory{
		Packages: []sca.Package{{Ecosystem: "Go", Name: "example", Version: "1.0.0", Scope: "runtime", SourceFile: "go.mod"}},
		Files:    []string{"go.mod"},
	}
	w := &worker{opts: Options{
		SyftMode:   "runner",
		ScanRunner: scanremote.NewClient(server.URL, "token", 0),
	}}
	result := w.enrichInventoryWithSyft(context.Background(), slog.New(slog.NewTextHandler(io.Discard, nil)), inventory, workspace)
	if len(result.Packages) != 1 {
		t.Fatalf("lockfile inventory should be preserved: %+v", result)
	}
	if len(result.Limitations) == 0 || inventoryCoverageComplete(result) {
		t.Fatalf("runner outage must mark coverage incomplete: %+v", result)
	}
	if !strings.Contains(strings.Join(result.Limitations, " "), "Syft SBOM enrichment failed") {
		t.Fatalf("unexpected limitation: %v", result.Limitations)
	}
}

func TestSyftRunnerTimeoutAndIncompleteOutcomes(t *testing.T) {
	for _, outcome := range []scanapi.Outcome{scanapi.OutcomeTimeout, scanapi.OutcomeIncomplete} {
		t.Run(string(outcome), func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_ = json.NewEncoder(w).Encode(scanapi.Result{
					Scanner:     scanapi.ScannerSyft,
					Outcome:     outcome,
					Limitations: []string{"runner limitation"},
					Coverage:    scanner.Coverage{Status: string(outcome)},
				})
			}))
			defer server.Close()
			inventory := sca.Inventory{Files: []string{"go.mod"}}
			w := &worker{opts: Options{
				SyftMode:   "runner",
				ScanRunner: scanremote.NewClient(server.URL, "token", 0),
			}}
			result := w.enrichInventoryWithSyft(context.Background(), slog.New(slog.NewTextHandler(io.Discard, nil)), inventory, t.TempDir())
			if len(result.Limitations) < 2 || !inventoryCoverageCompleteOrLimitationContains(result, "runner limitation") {
				t.Fatalf("unexpected limitations for %s: %v", outcome, result.Limitations)
			}
		})
	}
}

func containsFile(files []string, target string) bool {
	for _, file := range files {
		if file == target {
			return true
		}
	}
	return false
}

func inventoryCoverageCompleteOrLimitationContains(inventory sca.Inventory, value string) bool {
	for _, limitation := range inventory.Limitations {
		if strings.Contains(limitation, value) {
			return true
		}
	}
	return false
}

func TestMergeSyftPackagesMatchesEcosystemAliasesAndLicenses(t *testing.T) {
	inventory := sca.Inventory{Packages: []sca.Package{
		{Ecosystem: "Maven", Name: "org.example:demo", Version: "1.0.0", SourceFile: "pom.xml"},
		{Ecosystem: "RubyGems", Name: "rack", Version: "2.2.6", SourceFile: "Gemfile.lock"},
		{Ecosystem: "Packagist", Name: "guzzlehttp/guzzle", Version: "7.4.0", SourceFile: "composer.lock"},
		{Ecosystem: "SwiftURL", Name: "swift-nio", Version: "2.65.0", SourceFile: "Package.resolved"},
		{Ecosystem: "Pub", Name: "http", Version: "1.2.0", SourceFile: "pubspec.lock"},
		{Ecosystem: "Hex", Name: "plug", Version: "1.15.3", SourceFile: "mix.lock"},
	}}
	merged := mergeSyftPackages(inventory, []sca.Package{
		{Ecosystem: "Maven", Name: "org.example:demo", Version: "1.0.0", License: "Apache-2.0"},
		{Ecosystem: "RubyGems", Name: "rack", Version: "2.2.6", License: "MIT"},
		{Ecosystem: "Packagist", Name: "guzzlehttp/guzzle", Version: "7.4.0", License: "MIT"},
		{Ecosystem: "SwiftURL", Name: "swift-nio", Version: "2.65.0", License: "Apache-2.0"},
		{Ecosystem: "Pub", Name: "http", Version: "1.2.0", License: "BSD-3-Clause"},
		{Ecosystem: "Hex", Name: "plug", Version: "1.15.3", License: "Apache-2.0"},
	})
	if len(merged.Packages) != len(inventory.Packages) {
		t.Fatalf("expected licenses to merge into existing packages, got %+v", merged.Packages)
	}
	for i, pkg := range merged.Packages {
		if pkg.License == "" || pkg.SourceFile != inventory.Packages[i].SourceFile {
			t.Errorf("package %s did not keep source/enrich license: %+v", pkg.Name, pkg)
		}
	}
}

func TestSyftJSONNormalizesNewEcosystemsAndLicenses(t *testing.T) {
	packages, err := sca.ParseSyftJSON([]byte(`{"artifacts":[
		{"name":"org.example:demo","version":"1.0.0","purl":"pkg:maven/org.example/demo@1.0.0","licenses":[{"value":"Apache-2.0"}]},
		{"name":"http","version":"1.2.0","purl":"pkg:pub/http@1.2.0","licenses":[{"value":"BSD-3-Clause"}]},
		{"name":"plug","version":"1.15.3","purl":"pkg:hex/plug@1.15.3","licenses":[{"value":"Apache-2.0"}]},
		{"name":"path","version":"1.0.0","purl":"pkg:github/org/path@1.0.0","licenses":[{"value":"MIT"},{"value":"Apache-2.0"}]}
	]}`), "syft")
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]sca.Package{}
	for _, pkg := range packages {
		byName[pkg.Name] = pkg
	}
	if byName["org.example:demo"].Ecosystem != "Maven" || byName["http"].Ecosystem != "Pub" || byName["plug"].Ecosystem != "Hex" {
		t.Fatalf("unexpected ecosystems: %+v", byName)
	}
	if byName["path"].License != "MIT OR Apache-2.0" {
		t.Fatalf("multiple Syft licenses should be preserved as OR expression: %+v", byName["path"])
	}
}
