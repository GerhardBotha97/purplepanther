package worker

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/purplepanther/purplepanther/internal/sca"
	"github.com/purplepanther/purplepanther/internal/scanapi"
	"github.com/purplepanther/purplepanther/internal/scanner"
	scanremote "github.com/purplepanther/purplepanther/internal/scanner/remote"
)

func TestSecretsExecutionMetadata(t *testing.T) {
	result := scanner.Result{
		Outcome:        scanner.OutcomeIncomplete,
		ScannerVersion: "v2.0.2",
		Coverage: scanner.Coverage{
			Status:   "incomplete",
			Warnings: []string{"warning-a"},
		},
		Diagnostics: []string{"warning-a", "diagnostic-b"},
	}
	meta := secretsExecutionMetadata("", result)
	if meta.Mode != "local" || meta.Outcome != "incomplete" || meta.ScannerVersion != "v2.0.2" || meta.CoverageStatus != "incomplete" {
		t.Fatalf("unexpected metadata: %+v", meta)
	}
	if len(meta.Limitations) != 2 || meta.Limitations[0] != "warning-a" || meta.Limitations[1] != "diagnostic-b" {
		t.Fatalf("limitations not deduplicated: %+v", meta.Limitations)
	}
	coverage := map[string]any{}
	w := &worker{opts: Options{SecretsMode: "runner"}}
	w.recordSecretsScanCoverage(coverage, result)
	data := marshalScanCoverage(coverage)
	var decoded struct {
		Scanners struct {
			Secrets scanExecutionMetadata `json:"secrets"`
		} `json:"scanners"`
	}
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Scanners.Secrets.Mode != "runner" || decoded.Scanners.Secrets.ScannerVersion != "v2.0.2" {
		t.Fatalf("unexpected persisted coverage: %s", data)
	}
}

func TestSyftDetailedRunnerMetadataAndOutage(t *testing.T) {
	workspace := t.TempDir()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(scanapi.Result{
			Scanner:        scanapi.ScannerSyft,
			Outcome:        scanapi.OutcomeComplete,
			Packages:       []sca.Package{{Ecosystem: "npm", Name: "lodash", Version: "4.17.20", SourceFile: "syft"}},
			Coverage:       scanner.Coverage{Status: "complete"},
			DurationMS:     42,
			ScannerVersion: "1.57.2",
		})
	}))
	defer server.Close()
	w := &worker{opts: Options{SyftMode: "runner", ScanRunner: scanremote.NewClient(server.URL, "token", 0)}}
	inventory, meta := w.enrichInventoryWithSyftDetailed(context.Background(), log, sca.Inventory{}, workspace)
	if len(inventory.Packages) != 1 || !containsFile(inventory.Files, "syft.json") {
		t.Fatalf("unexpected inventory: %+v", inventory)
	}
	if meta.Mode != "runner" || meta.Outcome != "complete" || meta.ScannerVersion != "1.57.2" || meta.DurationMS != 42 || meta.CoverageStatus != "complete" {
		t.Fatalf("unexpected metadata: %+v", meta)
	}

	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer down.Close()
	w = &worker{opts: Options{SyftMode: "runner", ScanRunner: scanremote.NewClient(down.URL, "token", 0)}}
	inventory, meta = w.enrichInventoryWithSyftDetailed(context.Background(), log, sca.Inventory{}, workspace)
	if meta.Outcome != "error" || meta.CoverageStatus != "incomplete" || !strings.Contains(strings.Join(meta.Limitations, " "), "Syft SBOM enrichment failed") {
		t.Fatalf("unexpected outage metadata: %+v", meta)
	}
	if len(inventory.Packages) != 0 {
		t.Fatalf("outage changed lockfile inventory: %+v", inventory)
	}

	disabled := &worker{opts: Options{SyftMode: "disabled"}}
	_, meta = disabled.enrichInventoryWithSyftDetailed(context.Background(), log, sca.Inventory{}, workspace)
	if meta.Mode != "disabled" || meta.Outcome != "disabled" {
		t.Fatalf("unexpected disabled metadata: %+v", meta)
	}
}

func TestSupplyChainErrorMetadata(t *testing.T) {
	w := &worker{opts: Options{SyftMode: "runner"}}
	coverage := map[string]any{}
	w.recordSupplyScanCoverage(coverage, supplySummary{}, io.EOF)
	data, err := json.Marshal(coverage)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"outcome":"error"`) || !strings.Contains(string(data), `"mode":"runner"`) {
		t.Fatalf("unexpected supply error metadata: %s", data)
	}
}
