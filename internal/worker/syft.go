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

// mergeSyftPackages enriches the lockfile inventory with Syft-detected
// packages. Existing packages gain missing license/PURL metadata; unknown
// packages are appended once.
func mergeSyftPackages(inventory sca.Inventory, syftPackages []sca.Package) sca.Inventory {
	type key struct{ ecosystem, name, version string }
	normalize := func(value string) string {
		switch strings.ToLower(strings.TrimSpace(value)) {
		case "pypi", "pip":
			return "pypi"
		case "go", "golang":
			return "go"
		case "crates.io", "cargo":
			return "cargo"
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

func (w *worker) enrichInventoryWithSyft(ctx context.Context, log *slog.Logger, inventory sca.Inventory, workspace string) sca.Inventory {
	mode := strings.ToLower(strings.TrimSpace(w.opts.SyftMode))
	switch mode {
	case "disabled":
		return inventory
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

func (w *worker) enrichInventoryWithSyftLocal(ctx context.Context, log *slog.Logger, inventory sca.Inventory, workspace string) sca.Inventory {
	binary := strings.TrimSpace(w.opts.SyftBinary)
	if binary == "" {
		binary = "syft"
	}
	if _, err := exec.LookPath(binary); err != nil {
		return inventory
	}
	runCtx, cancel := context.WithTimeout(ctx, syftTimeout)
	defer cancel()
	stdout := &cappedBuffer{limit: 64 << 20}
	cmd := exec.CommandContext(runCtx, binary, workspace, "-o", "syft-json", "-q")
	cmd.Stdout = stdout
	cmd.Stderr = io.Discard
	if err := cmd.Run(); err != nil {
		log.Warn("syft scan unavailable", "error", err)
		inventory.Limitations = append(inventory.Limitations, "Syft SBOM enrichment failed; lockfile inventory used")
		return inventory
	}
	packages, err := sca.ParseSyftJSON(stdout.buf.Bytes(), "syft")
	if err != nil {
		log.Warn("syft output parse failed", "error", err)
		inventory.Limitations = append(inventory.Limitations, "Syft output could not be parsed; lockfile inventory used")
		return inventory
	}
	inventory = mergeSyftPackages(inventory, packages)
	return addSyftFile(inventory)
}

func (w *worker) enrichInventoryWithSyftRunner(ctx context.Context, log *slog.Logger, inventory sca.Inventory, workspace string) sca.Inventory {
	if w.opts.ScanRunner == nil {
		log.Warn("syft runner is not configured")
		inventory.Limitations = append(inventory.Limitations, "Syft SBOM enrichment failed; lockfile inventory used")
		return inventory
	}
	result, err := w.opts.ScanRunner.ScanSyft(ctx, workspace)
	if err != nil {
		log.Warn("syft runner scan unavailable", "error", err)
		inventory.Limitations = append(inventory.Limitations, "Syft SBOM enrichment failed; lockfile inventory used")
		return inventory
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
		for _, limitation := range result.Limitations {
			if limitation != "" && limitation != fallback {
				inventory.Limitations = append(inventory.Limitations, limitation)
			}
		}
	} else {
		for _, limitation := range result.Limitations {
			if limitation != "" {
				inventory.Limitations = append(inventory.Limitations, limitation)
			}
		}
	}
	if len(result.Packages) > 0 || result.Outcome == scanapi.OutcomeComplete {
		inventory = mergeSyftPackages(inventory, result.Packages)
		inventory = addSyftFile(inventory)
	}
	return inventory
}
