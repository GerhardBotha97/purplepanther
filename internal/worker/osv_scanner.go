package worker

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/purplepanther/purplepanther/internal/sca"
	"github.com/purplepanther/purplepanther/internal/scanapi"
)

const defaultOSVScannerTimeout = 2 * time.Minute

func (w *worker) osvScannerMode() string {
	mode := strings.ToLower(strings.TrimSpace(w.opts.OSVScannerMode))
	if mode == "" {
		return "disabled"
	}
	return mode
}

func (w *worker) osvScannerTimeout() time.Duration {
	if w.opts.OSVScannerTimeout > 0 {
		return w.opts.OSVScannerTimeout
	}
	return defaultOSVScannerTimeout
}

func (w *worker) runOSVScanner(ctx context.Context, log *slog.Logger, workspace string) ([]sca.OSVScannerFinding, scanExecutionMetadata) {
	switch w.osvScannerMode() {
	case "disabled":
		return nil, scanExecutionMetadata{Mode: "disabled", Outcome: "disabled", CoverageStatus: "disabled"}
	case "runner":
		return w.runOSVScannerRunner(ctx, log, workspace)
	case "local":
		return w.runOSVScannerLocal(ctx, log, workspace)
	default:
		return nil, scanExecutionMetadata{
			Mode:           w.osvScannerMode(),
			Outcome:        "error",
			CoverageStatus: "incomplete",
			Limitations:    []string{"unsupported OSV-Scanner mode"},
		}
	}
}

func (w *worker) runOSVScannerRunner(ctx context.Context, log *slog.Logger, workspace string) ([]sca.OSVScannerFinding, scanExecutionMetadata) {
	meta := scanExecutionMetadata{Mode: "runner"}
	if w.opts.ScanRunner == nil {
		log.Warn("osv-scanner runner is not configured")
		meta.Outcome = "error"
		meta.CoverageStatus = "incomplete"
		meta.Limitations = []string{"OSV-Scanner runner is not configured; advisory database matching used"}
		return nil, meta
	}
	result, err := w.opts.ScanRunner.ScanOSV(ctx, workspace)
	if err != nil {
		log.Warn("osv-scanner runner scan unavailable", "error", err)
		meta.Outcome = "error"
		meta.CoverageStatus = "incomplete"
		meta.Limitations = []string{"OSV-Scanner runner scan unavailable; advisory database matching used"}
		return nil, meta
	}
	meta.Outcome = string(result.Outcome)
	meta.ScannerVersion = result.ScannerVersion
	meta.DurationMS = result.DurationMS
	meta.CoverageStatus = result.Coverage.Status
	if meta.CoverageStatus == "" {
		meta.CoverageStatus = string(result.Outcome)
	}
	meta.Limitations = append(meta.Limitations, result.Limitations...)
	if result.Outcome != scanapi.OutcomeComplete && len(result.Limitations) == 0 {
		meta.Limitations = append(meta.Limitations, fmt.Sprintf("OSV-Scanner %s; advisory database matching used", result.Outcome))
	}
	findings := sca.OSVScannerFindingsFromScanner(result.Findings)
	return findings, meta
}

func (w *worker) runOSVScannerLocal(ctx context.Context, log *slog.Logger, workspace string) ([]sca.OSVScannerFinding, scanExecutionMetadata) {
	meta := scanExecutionMetadata{Mode: "local"}
	binary := strings.TrimSpace(w.opts.OSVScannerBinary)
	if binary == "" {
		binary = "osv-scanner"
	}
	resolved, err := exec.LookPath(binary)
	if err != nil {
		log.Warn("osv-scanner binary unavailable")
		meta.Outcome = "error"
		meta.CoverageStatus = "incomplete"
		meta.Limitations = []string{"OSV-Scanner binary unavailable; advisory database matching used"}
		return nil, meta
	}
	started := time.Now()
	runCtx, cancel := context.WithTimeout(ctx, w.osvScannerTimeout())
	defer cancel()
	cmd := exec.CommandContext(runCtx, resolved,
		"scan", "source",
		"--offline",
		"--recursive",
		"--format", "json",
		"--allow-no-lockfiles",
		workspace,
	)
	env := []string{}
	for _, entry := range os.Environ() {
		if strings.HasPrefix(entry, "OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=") {
			continue
		}
		env = append(env, entry)
	}
	if strings.TrimSpace(w.opts.OSVDatabaseDir) != "" {
		env = append(env, "OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY="+w.opts.OSVDatabaseDir)
	}
	cmd.Env = env
	stdout := &cappedBuffer{limit: 64 << 20}
	stderr := &cappedBuffer{limit: 64 << 10}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	runErr := cmd.Run()
	meta.DurationMS = time.Since(started).Milliseconds()
	if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
		meta.Outcome = "timeout"
		meta.CoverageStatus = "timeout"
		meta.Limitations = []string{"OSV-Scanner timed out; advisory database matching used"}
		return nil, meta
	}
	exitCode := 0
	if runErr != nil {
		var exitErr *exec.ExitError
		if errors.As(runErr, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			message := strings.TrimSpace(stderr.String())
			if message == "" {
				message = runErr.Error()
			}
			log.Warn("osv-scanner scan failed", "error", runErr)
			meta.Outcome = "error"
			meta.CoverageStatus = "incomplete"
			meta.Limitations = []string{truncateDiagnostic(message)}
			return nil, meta
		}
	}
	if exitCode != 0 && exitCode != 1 {
		message := strings.TrimSpace(stderr.String())
		if message == "" {
			message = fmt.Sprintf("osv-scanner exited with code %d", exitCode)
		}
		meta.Outcome = "error"
		meta.CoverageStatus = "incomplete"
		meta.Limitations = []string{truncateDiagnostic(message)}
		return nil, meta
	}
	parsed, err := sca.ParseOSVScannerJSON(stdout.Bytes(), workspace)
	if err != nil {
		meta.Outcome = "error"
		meta.CoverageStatus = "incomplete"
		meta.Limitations = []string{"OSV-Scanner output could not be parsed; advisory database matching used"}
		return nil, meta
	}
	limitations := sca.OSVScannerStderrLimitations(stderr.String(), len(parsed.Findings))
	meta.ScannerVersion = osvScannerLocalVersion(ctx, resolved)
	meta.Limitations = append(meta.Limitations, limitations...)
	if len(limitations) > 0 {
		meta.Outcome = "incomplete"
		meta.CoverageStatus = "incomplete"
	} else {
		meta.Outcome = "complete"
		meta.CoverageStatus = "complete"
	}
	return parsed.Findings, meta
}

func osvScannerLocalVersion(ctx context.Context, binary string) string {
	versionCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	output, err := exec.CommandContext(versionCtx, binary, "--version").Output()
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(output), "\n") {
		line = strings.TrimSpace(line)
		if value, ok := strings.CutPrefix(line, "osv-scanner version:"); ok {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

func mergeOSVScannerFindings(inventory sca.Inventory, findings []sca.OSVScannerFinding) (sca.Inventory, []sca.AdvisoryMatch) {
	if len(findings) == 0 {
		return inventory, nil
	}
	lookup := map[string][]int{}
	keyFor := func(ecosystem, name, version string) string {
		return strings.ToLower(sca.OSVEcosystem(ecosystem)) + "|" + strings.ToLower(strings.TrimSpace(name)) + "|" + strings.TrimSpace(version)
	}
	for index, pkg := range inventory.Packages {
		key := keyFor(pkg.Ecosystem, pkg.Name, pkg.Version)
		lookup[key] = append(lookup[key], index)
	}
	additional := make([]sca.AdvisoryMatch, 0, len(findings))
	seen := map[string]bool{}
	for _, finding := range findings {
		if finding.ID == "" || finding.Package.Name == "" || finding.Package.Version == "" {
			continue
		}
		key := keyFor(finding.Package.Ecosystem, finding.Package.Name, finding.Package.Version)
		indices := lookup[key]
		packageIndex := -1
		for _, candidate := range indices {
			if inventory.Packages[candidate].SourceFile == finding.SourceFile {
				packageIndex = candidate
				break
			}
		}
		if packageIndex < 0 && len(indices) > 0 {
			packageIndex = indices[0]
		}
		if packageIndex < 0 {
			pkg := finding.Package
			pkg.Ecosystem = sca.OSVEcosystem(pkg.Ecosystem)
			pkg.SourceFile = finding.SourceFile
			if pkg.SourceFile == "" {
				pkg.SourceFile = "osv-scanner"
			}
			if pkg.Scope == "" {
				pkg.Scope = "production"
			}
			inventory.Packages = append(inventory.Packages, pkg)
			packageIndex = len(inventory.Packages) - 1
			lookup[key] = append(lookup[key], packageIndex)
		}
		pkg := inventory.Packages[packageIndex]
		matchKey := strings.ToLower(finding.ID) + "|" + key
		if seen[matchKey] {
			continue
		}
		seen[matchKey] = true
		match := finding.AdvisoryMatch()
		match.Package = pkg
		if match.Package.SourceFile == "" {
			match.Package.SourceFile = finding.SourceFile
		}
		match.Advisory.Ecosystem = pkg.Ecosystem
		match.Advisory.Package = pkg.Name
		match.Advisory.Affected = []string{pkg.Version}
		additional = append(additional, match)
	}
	return inventory, additional
}

func mergeAdvisoryMatches(existing, additional []sca.AdvisoryMatch) []sca.AdvisoryMatch {
	out := append([]sca.AdvisoryMatch(nil), existing...)
	if len(additional) == 0 {
		return out
	}
	keyFor := func(match sca.AdvisoryMatch) string {
		return strings.ToLower(match.Advisory.ID) + "|" +
			strings.ToLower(sca.OSVEcosystem(match.Package.Ecosystem)) + "|" +
			strings.ToLower(strings.TrimSpace(match.Package.Name)) + "|" +
			strings.TrimSpace(match.Package.Version)
	}
	index := make(map[string]int, len(out))
	for i, match := range out {
		index[keyFor(match)] = i
	}
	for _, match := range additional {
		key := keyFor(match)
		if position, ok := index[key]; ok {
			if out[position].Advisory.FixedVersion == "" && match.Advisory.FixedVersion != "" {
				out[position].Advisory.FixedVersion = match.Advisory.FixedVersion
			}
			if len(out[position].Advisory.Aliases) == 0 && len(match.Advisory.Aliases) > 0 {
				out[position].Advisory.Aliases = append([]string(nil), match.Advisory.Aliases...)
			}
			continue
		}
		index[key] = len(out)
		out = append(out, match)
	}
	return out
}

func truncateDiagnostic(value string) string {
	value = strings.TrimSpace(value)
	if len(value) > 500 {
		return value[:500] + "..."
	}
	return value
}
