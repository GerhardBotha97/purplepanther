package worker

import (
	"context"
	"encoding/json"
	"log/slog"
	"strings"

	"github.com/purplepanther/purplepanther/internal/scanner"
)

type scanExecutionMetadata struct {
	Mode           string   `json:"mode,omitempty"`
	Outcome        string   `json:"outcome"`
	ScannerVersion string   `json:"scanner_version,omitempty"`
	CoverageStatus string   `json:"coverage_status,omitempty"`
	DurationMS     int64    `json:"duration_ms,omitempty"`
	HistoryDepth   int      `json:"history_depth,omitempty"`
	Limitations    []string `json:"limitations,omitempty"`
}

func secretsExecutionMetadata(mode string, result scanner.Result) scanExecutionMetadata {
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode == "" {
		mode = "local"
	}
	limitations := []string{}
	seen := map[string]bool{}
	for _, value := range append(append([]string{}, result.Coverage.Warnings...), result.Diagnostics...) {
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		limitations = append(limitations, value)
	}
	return scanExecutionMetadata{
		Mode:           mode,
		Outcome:        string(result.Outcome),
		ScannerVersion: result.ScannerVersion,
		CoverageStatus: result.Coverage.Status,
		Limitations:    limitations,
	}
}

func (w *worker) recordSecretsScanCoverage(coverage map[string]any, result scanner.Result) {
	addScannerCoverage(coverage, "secrets", secretsExecutionMetadata(w.opts.SecretsMode, result))
}

func (w *worker) recordSupplyScanCoverage(coverage map[string]any, supply supplySummary, supplyErr error) {
	if supplyErr != nil {
		addScannerCoverage(coverage, "syft", scanExecutionMetadata{
			Mode:           w.syftMode(),
			Outcome:        "error",
			CoverageStatus: "incomplete",
			Limitations:    []string{"Supply-chain analysis failed"},
		})
		addScannerCoverage(coverage, "osv", scanExecutionMetadata{
			Mode:           w.osvScannerMode(),
			Outcome:        "error",
			CoverageStatus: "incomplete",
			Limitations:    []string{"Supply-chain analysis failed"},
		})
		return
	}
	addScannerCoverage(coverage, "syft", supply.SyftMetadata)
	addScannerCoverage(coverage, "osv", supply.OSVScannerMetadata)
}

func addScannerCoverage(coverage map[string]any, scannerName string, metadata scanExecutionMetadata) {
	if coverage == nil {
		return
	}
	scanners, ok := coverage["scanners"].(map[string]any)
	if !ok || scanners == nil {
		scanners = map[string]any{}
		coverage["scanners"] = scanners
	}
	scanners[scannerName] = metadata
}

func (w *worker) recordScanAttribution(ctx context.Context, log *slog.Logger, coverage map[string]any, scanRunID string, resolved, skippedExisting int, scope string) {
	if coverage == nil || scanRunID == "" || w.st == nil {
		return
	}
	fresh, existing, err := w.st.CountNewFindingsForScan(ctx, scanRunID)
	if err != nil {
		log.Warn("scan attribution calculation failed", "error", err)
		return
	}
	existing += skippedExisting
	coverage["attribution"] = map[string]any{
		"new":      fresh,
		"existing": existing,
		"resolved": resolved,
		"scope":    scope,
	}
}

func marshalScanCoverage(coverage map[string]any) []byte {
	if len(coverage) == 0 {
		return []byte(`{}`)
	}
	data, err := json.Marshal(coverage)
	if err != nil {
		return []byte(`{}`)
	}
	return data
}
