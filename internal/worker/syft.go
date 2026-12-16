package worker

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"os/exec"
	"strings"
	"time"

	"github.com/purplepanther/purplepanther/internal/sca"
	"github.com/purplepanther/purplepanther/internal/scanapi"
)

const syftTimeout = 2 * time.Minute

type cappedBuffer struct {
	buf   bytes.Buffer
	limit int64
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	remaining := c.limit - int64(c.buf.Len())
	if remaining > 0 {
		if int64(len(p)) > remaining {
			p = p[:remaining]
		}
		_, _ = c.buf.Write(p)
	}
	return len(p), nil
}

func (c *cappedBuffer) Bytes() []byte  { return c.buf.Bytes() }
func (c *cappedBuffer) String() string { return c.buf.String() }

// mergeSyftPackages enriches the lockfile inventory with Syft-detected
// packages. Existing packages gain missing license/PURL metadata; unknown
// packages are appended once.
func mergeSyftPackages(inventory sca.Inventory, syftPackages []sca.Package) sca.Inventory {
	type key struct{ ecosystem, name, version string }
	normalize := func(value string) string {
		switch strings.ToLower(strings.TrimSpace(value)) {
		case "pypi", "pip", "python":
			return "pypi"
		case "go", "golang", "gomod":
			return "go"
		case "crates.io", "cargo":
			return "crates.io"
		case "rubygems", "gem", "bundler":
			return "rubygems"
		case "packagist", "composer":
			return "packagist"
		case "swifturl", "swift", "swiftpm":
			return "swifturl"
		case "maven", "gradle":
			return "maven"
		case "nuget", "dotnet":
			return "nuget"
		case "pub", "dart":
			return "pub"
		case "hex", "elixir":
			return "hex"
		default:
			return strings.ToLower(strings.TrimSpace(value))
		}
	}
	index := map[key]int{}
	for i, pkg := range inventory.Packages {
		index[key{normalize(pkg.Ecosystem), pkg.Name, pkg.Version}] = i
	}
	for _, pkg := range syftPackages {
		lookup := key{normalize(pkg.Ecosystem), pkg.Name, pkg.Version}
		if existingIndex, ok := index[lookup]; ok {
			existing := &inventory.Packages[existingIndex]
			if existing.License == "" && pkg.License != "" {
				existing.License = pkg.License
			}
			if existing.PURL == "" && pkg.PURL != "" {
				existing.PURL = pkg.PURL
			}
			continue
		}
		inventory.Packages = append(inventory.Packages, pkg)
		index[lookup] = len(inventory.Packages) - 1
	}
	return inventory
}

func (w *worker) syftMode() string {
	mode := strings.ToLower(strings.TrimSpace(w.opts.SyftMode))
	if mode == "" {
		return "local"
	}
	return mode
}

func (w *worker) enrichInventoryWithSyft(ctx context.Context, log *slog.Logger, inventory sca.Inventory, workspace string) sca.Inventory {
	enriched, _ := w.enrichInventoryWithSyftDetailed(ctx, log, inventory, workspace)
	return enriched
}

func (w *worker) enrichInventoryWithSyftDetailed(ctx context.Context, log *slog.Logger, inventory sca.Inventory, workspace string) (sca.Inventory, scanExecutionMetadata) {
	switch w.syftMode() {
	case "disabled":
		return inventory, scanExecutionMetadata{Mode: "disabled", Outcome: "disabled", CoverageStatus: "disabled"}
	case "runner":
		return w.enrichInventoryWithSyftRunner(ctx, log, inventory, workspace)
	default:
		return w.enrichInventoryWithSyftLocal(ctx, log, inventory, workspace)
	}
}

func addSyftFile(inventory sca.Inventory) sca.Inventory {
	for _, file := range inventory.Files {
		if file == "syft.json" {
			return inventory
		}
	}
	inventory.Files = append(inventory.Files, "syft.json")
	return inventory
}

func (w *worker) enrichInventoryWithSyftLocal(ctx context.Context, log *slog.Logger, inventory sca.Inventory, workspace string) (sca.Inventory, scanExecutionMetadata) {
	meta := scanExecutionMetadata{Mode: "local", Outcome: "skipped", CoverageStatus: "unchanged"}
	binary := strings.TrimSpace(w.opts.SyftBinary)
	if binary == "" {
		binary = "syft"
	}
	if _, err := exec.LookPath(binary); err != nil {
		return inventory, meta
	}
	started := time.Now()
	runCtx, cancel := context.WithTimeout(ctx, syftTimeout)
	defer cancel()
	stdout := &cappedBuffer{limit: 64 << 20}
	cmd := exec.CommandContext(runCtx, binary, workspace, "-o", "syft-json", "-q")
	cmd.Stdout = stdout
	cmd.Stderr = io.Discard
	if err := cmd.Run(); err != nil {
		log.Warn("syft scan unavailable", "error", err)
		limitation := "Syft SBOM enrichment failed; lockfile inventory used"
		inventory.Limitations = append(inventory.Limitations, limitation)
		meta.Outcome = "error"
		meta.CoverageStatus = "incomplete"
		meta.DurationMS = time.Since(started).Milliseconds()
		meta.Limitations = []string{limitation}
		return inventory, meta
	}
	packages, err := sca.ParseSyftJSON(stdout.buf.Bytes(), "syft")
	if err != nil {
		log.Warn("syft output parse failed", "error", err)
		limitation := "Syft output could not be parsed; lockfile inventory used"
		inventory.Limitations = append(inventory.Limitations, limitation)
		meta.Outcome = "error"
		meta.CoverageStatus = "incomplete"
		meta.DurationMS = time.Since(started).Milliseconds()
		meta.Limitations = []string{limitation}
		return inventory, meta
	}
	inventory = mergeSyftPackages(inventory, packages)
	inventory = addSyftFile(inventory)
	meta.Outcome = "complete"
	meta.CoverageStatus = "complete"
	meta.DurationMS = time.Since(started).Milliseconds()
	return inventory, meta
}

func (w *worker) enrichInventoryWithSyftRunner(ctx context.Context, log *slog.Logger, inventory sca.Inventory, workspace string) (sca.Inventory, scanExecutionMetadata) {
	meta := scanExecutionMetadata{Mode: "runner"}
	if w.opts.ScanRunner == nil {
		log.Warn("syft runner is not configured")
		limitation := "Syft SBOM enrichment failed; lockfile inventory used"
		inventory.Limitations = append(inventory.Limitations, limitation)
		meta.Outcome = "error"
		meta.CoverageStatus = "incomplete"
		meta.Limitations = []string{limitation}
		return inventory, meta
	}
	result, err := w.opts.ScanRunner.ScanSyft(ctx, workspace)
	if err != nil {
		log.Warn("syft runner scan unavailable", "error", err)
		limitation := "Syft SBOM enrichment failed; lockfile inventory used"
		inventory.Limitations = append(inventory.Limitations, limitation)
		meta.Outcome = "error"
		meta.CoverageStatus = "incomplete"
		meta.Limitations = []string{limitation}
		return inventory, meta
	}
	meta.Outcome = string(result.Outcome)
	meta.ScannerVersion = result.ScannerVersion
	meta.DurationMS = result.DurationMS
	meta.CoverageStatus = result.Coverage.Status
	if meta.CoverageStatus == "" {
		meta.CoverageStatus = string(result.Outcome)
	}
	if result.Outcome != scanapi.OutcomeComplete {
		fallback := "Syft SBOM enrichment failed; lockfile inventory used"
		switch result.Outcome {
		case scanapi.OutcomeTimeout:
			fallback = "Syft SBOM enrichment timed out; lockfile inventory used"
		case scanapi.OutcomeIncomplete:
			fallback = "Syft SBOM enrichment incomplete; lockfile inventory used"
		}
		inventory.Limitations = append(inventory.Limitations, fallback)
		meta.Limitations = append(meta.Limitations, fallback)
		for _, limitation := range result.Limitations {
			if limitation != "" && limitation != fallback {
				inventory.Limitations = append(inventory.Limitations, limitation)
				meta.Limitations = append(meta.Limitations, limitation)
			}
		}
	} else {
		for _, limitation := range result.Limitations {
			if limitation != "" {
				inventory.Limitations = append(inventory.Limitations, limitation)
				meta.Limitations = append(meta.Limitations, limitation)
			}
		}
	}
	if len(result.Packages) > 0 || result.Outcome == scanapi.OutcomeComplete {
		inventory = mergeSyftPackages(inventory, result.Packages)
		inventory = addSyftFile(inventory)
	}
	return inventory, meta
}
