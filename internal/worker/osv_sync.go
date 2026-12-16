package worker

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/purplepanther/purplepanther/internal/sca"
	"github.com/purplepanther/purplepanther/internal/store"
)

func (w *worker) runOSVSync(ctx context.Context, log *slog.Logger) error {
	started := time.Now()
	generation := started.UTC().Format("20060102T150405Z")
	syncRunID, err := w.st.StartAdvisorySync(ctx, "osv", generation)
	if err != nil {
		return err
	}
	pkgs, err := w.st.ListOSVPackages(ctx, 5000)
	if err != nil {
		_ = w.st.FinishAdvisorySync(ctx, syncRunID, "failed", err.Error(), nil)
		return err
	}
	upserted, withdrawn := 0, 0
	advisoryCount := 0
	if len(pkgs) > 0 {
		queries := make([]sca.OSVQuery, 0, len(pkgs))
		for _, pkg := range pkgs {
			queries = append(queries, sca.OSVQueryForPackage(pkg.Ecosystem, pkg.Name, pkg.Version))
		}
		client := sca.NewOSVClient(w.cfg.OSVBaseURL)
		normalizedAdvisories := []sca.NormalizedOSVAdvisory{}
		const batchSize = 500
		for start := 0; start < len(queries); start += batchSize {
			end := start + batchSize
			if end > len(queries) {
				end = len(queries)
			}
			results, err := client.QueryBatch(ctx, queries[start:end])
			if err != nil {
				_ = w.st.FinishAdvisorySync(ctx, syncRunID, "failed", err.Error(), map[string]any{"packages": len(pkgs), "batch_offset": start})
				return fmt.Errorf("query osv batch: %w", err)
			}
			normalizedAdvisories = sca.MergeNormalizedOSVAdvisories(
				normalizedAdvisories,
				sca.NormalizeOSVResults(queries[start:end], results),
			)
		}
		advisories := make([]store.AdvisoryRecord, 0, len(normalizedAdvisories))
		for _, normalized := range normalizedAdvisories {
			advisories = append(advisories, store.AdvisoryRecord{
				ID: normalized.ID, Summary: normalized.Summary, Details: normalized.Details,
				Aliases: normalized.Aliases, Severity: normalized.Severity, Affected: normalized.Affected,
				ModifiedAt: normalized.ModifiedAt, RawDigest: normalized.RawDigest,
			})
		}
		advisoryCount = len(advisories)
		upserted, withdrawn, err = w.st.ApplyAdvisoryGeneration(ctx, "osv", advisories)
		if err != nil {
			_ = w.st.FinishAdvisorySync(ctx, syncRunID, "failed", err.Error(), nil)
			return err
		}
	}

	dbStats, dbErr := w.syncOSVOfflineDatabases(ctx, log, pkgs)
	stats := map[string]any{
		"packages":    len(pkgs),
		"advisories":  advisoryCount,
		"upserted":    upserted,
		"withdrawn":   withdrawn,
		"duration_ms": time.Since(started).Milliseconds(),
		"osv_db":      dbStats,
	}
	if dbErr != nil {
		_ = w.st.FinishAdvisorySync(ctx, syncRunID, "failed", dbErr.Error(), stats)
		return dbErr
	}
	if err := w.st.FinishAdvisorySync(ctx, syncRunID, "succeeded", "", stats); err != nil {
		return err
	}
	log.Info("osv sync complete",
		"packages", len(pkgs),
		"advisories", advisoryCount,
		"upserted", upserted,
		"withdrawn", withdrawn,
		"osv_db", dbStats,
	)
	return nil
}

func (w *worker) syncOSVOfflineDatabases(ctx context.Context, log *slog.Logger, pkgs []store.OSVPackage) (map[string]any, error) {
	stats := map[string]any{"enabled": false}
	directory := strings.TrimSpace(w.opts.OSVDatabaseDir)
	if directory == "" {
		return stats, nil
	}
	configured := splitCommaList(w.opts.OSVDatabaseEcosystems)
	if w.osvScannerMode() == "disabled" && len(configured) == 0 {
		stats["reason"] = "osv scanner disabled and no ecosystems configured"
		return stats, nil
	}
	ecosystems := configured
	if len(ecosystems) == 0 {
		seen := map[string]bool{}
		for _, pkg := range pkgs {
			ecosystem := sca.OSVEcosystem(pkg.Ecosystem)
			if ecosystem == "" || seen[ecosystem] {
				continue
			}
			seen[ecosystem] = true
			ecosystems = append(ecosystems, ecosystem)
		}
		sort.Strings(ecosystems)
	}
	stats["enabled"] = true
	stats["ecosystems"] = ecosystems
	if len(ecosystems) == 0 {
		stats["downloaded"] = 0
		stats["not_modified"] = 0
		stats["errors"] = []string{}
		return stats, nil
	}
	timeout := w.opts.OSVDatabaseTimeout
	if timeout <= 0 {
		timeout = 10 * time.Minute
	}
	results, err := sca.SyncOSVDatabases(ctx, sca.OSVDatabaseOptions{
		BaseURL:    w.opts.OSVDatabaseURL,
		Directory:  directory,
		Ecosystems: ecosystems,
		HTTPClient: &http.Client{Timeout: timeout},
	})
	downloaded, notModified := 0, 0
	errorsList := []string{}
	statuses := map[string]string{}
	for _, result := range results {
		statuses[result.Ecosystem] = result.Status
		switch result.Status {
		case "downloaded":
			downloaded++
		case "not_modified":
			notModified++
		case "error":
			errorsList = append(errorsList, result.Ecosystem+": "+result.Error)
		}
	}
	stats["downloaded"] = downloaded
	stats["not_modified"] = notModified
	stats["errors"] = errorsList
	stats["statuses"] = statuses
	if err != nil {
		log.Warn("OSV offline database sync incomplete", "error", err)
	}
	return stats, err
}

func missingOSVDatabaseEcosystems(directory string, inventory sca.Inventory) []string {
	directory = strings.TrimSpace(directory)
	if directory == "" {
		return nil
	}
	seen := map[string]bool{}
	missing := []string{}
	for _, pkg := range inventory.Packages {
		ecosystem := sca.OSVEcosystem(pkg.Ecosystem)
		if ecosystem == "" || seen[ecosystem] {
			continue
		}
		seen[ecosystem] = true
		path := filepath.Join(directory, "osv-scalibr", ecosystem, "all.zip")
		if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() && info.Size() > 0 {
			continue
		}
		missing = append(missing, ecosystem)
	}
	sort.Strings(missing)
	return missing
}

// enqueueMissingOSVDatabaseSync schedules an osv.sync job when the offline
// database is missing ecosystems discovered by a scan. Deduplication avoids
// piling up duplicate jobs while a sync is active.
func (w *worker) enqueueMissingOSVDatabaseSync(ctx context.Context, log *slog.Logger, inventory sca.Inventory) {
	if w.st == nil || (w.osvScannerMode() != "runner" && w.osvScannerMode() != "local") {
		return
	}
	missing := missingOSVDatabaseEcosystems(w.opts.OSVDatabaseDir, inventory)
	if len(missing) == 0 {
		return
	}
	dedupe := "osv-db-bootstrap:" + strings.Join(missing, ",")
	jobID, err := w.st.EnqueueJob(ctx, "osv.sync", []byte(`{}`), dedupe)
	if err != nil {
		log.Warn("enqueue OSV database bootstrap sync failed", "ecosystems", missing, "error", err)
		return
	}
	if jobID != "" {
		log.Info("queued OSV database bootstrap sync", "ecosystems", missing, "job_id", jobID)
	}
}

func splitCommaList(value string) []string {
	parts := strings.Split(value, ",")
	out := make([]string, 0, len(parts))
	seen := map[string]bool{}
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" || seen[part] {
			continue
		}
		seen[part] = true
		out = append(out, part)
	}
	return out
}
