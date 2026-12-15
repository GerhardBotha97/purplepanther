package worker

import (
	"context"
	"fmt"
	"log/slog"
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
	if len(pkgs) == 0 {
		if err := w.st.FinishAdvisorySync(ctx, syncRunID, "succeeded", "", map[string]any{"packages": 0, "upserted": 0, "withdrawn": 0}); err != nil {
			return err
		}
		return nil
	}
	queries := make([]sca.OSVQuery, 0, len(pkgs))
	for _, pkg := range pkgs {
		queries = append(queries, sca.OSVQueryForPackage(pkg.Ecosystem, pkg.Name, pkg.Version))
	}
	client := sca.NewOSVClient(w.cfg.OSVBaseURL)
	var advisories []store.AdvisoryRecord
	seen := map[string]bool{}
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
		for _, normalized := range sca.NormalizeOSVResults(queries[start:end], results) {
			if seen[normalized.ID] {
				continue
			}
			seen[normalized.ID] = true
			advisories = append(advisories, store.AdvisoryRecord{
				ID: normalized.ID, Summary: normalized.Summary, Details: normalized.Details,
				Aliases: normalized.Aliases, Severity: normalized.Severity, Affected: normalized.Affected,
				ModifiedAt: normalized.ModifiedAt, RawDigest: normalized.RawDigest,
			})
		}
	}
	upserted, withdrawn, err := w.st.ApplyAdvisoryGeneration(ctx, "osv", advisories)
	if err != nil {
		_ = w.st.FinishAdvisorySync(ctx, syncRunID, "failed", err.Error(), nil)
		return err
	}
	stats := map[string]any{
		"packages":    len(pkgs),
		"advisories":  len(advisories),
		"upserted":    upserted,
		"withdrawn":   withdrawn,
		"duration_ms": time.Since(started).Milliseconds(),
	}
	if err := w.st.FinishAdvisorySync(ctx, syncRunID, "succeeded", "", stats); err != nil {
		return err
	}
	log.Info("osv sync complete", "packages", len(pkgs), "advisories", len(advisories), "upserted", upserted, "withdrawn", withdrawn)
	return nil
}
