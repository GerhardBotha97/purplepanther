package runner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/purplepanther/purplepanther/internal/fetch"
	"github.com/purplepanther/purplepanther/internal/sca"
	"github.com/purplepanther/purplepanther/internal/scanapi"
	"github.com/purplepanther/purplepanther/internal/scanner"
	"github.com/purplepanther/purplepanther/internal/scanner/betterleaks"
)

const (
	maxScanBodyBytes     = 600 << 20
	maxScannerStderrSize = 64 << 10
)

// scannerExecutor describes how a scanner id maps to a container invocation
// and normalized result. Adding OSV-Scanner later only requires registering a
// new executor.
type scannerMount struct {
	Type            string
	Source          string
	Target          string
	ReadOnly        bool
	RequireExisting bool
}

type scannerExecutor struct {
	id        string
	buildArgs func(spec scanapi.Spec, configPath string) []string
	env       func(spec scanapi.Spec) map[string]string
	stdin     func(spec scanapi.Spec) string
	mounts    func(opts Options) ([]scannerMount, error)
	parse     func(spec scanapi.Spec, stdout, stderr string, exitCode int) scanapi.Result
}

var scannerExecutors = map[string]scannerExecutor{
	scanapi.ScannerBetterleaks: betterleaksExecutor(),
	scanapi.ScannerSyft:        syftExecutor(),
	scanapi.ScannerOSV:         osvScannerExecutor(),
}

func (r *Runner) handleScan(w http.ResponseWriter, req *http.Request) {
	r.handleScanFor(w, req, "")
}

func (r *Runner) handleScanSecrets(w http.ResponseWriter, req *http.Request) {
	r.handleScanFor(w, req, scanapi.ScannerBetterleaks)
}

func (r *Runner) handleScanSBOM(w http.ResponseWriter, req *http.Request) {
	r.handleScanFor(w, req, scanapi.ScannerSyft)
}

func (r *Runner) handleScanFor(w http.ResponseWriter, req *http.Request, expectedScanner string) {
	if !r.authorized(req) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "runner authentication required"})
		return
	}
	select {
	case r.scanSem <- struct{}{}:
		defer func() { <-r.scanSem }()
	case <-req.Context().Done():
		writeJSON(w, http.StatusRequestTimeout, map[string]string{"error": "scan request cancelled"})
		return
	}

	req.Body = http.MaxBytesReader(w, req.Body, maxScanBodyBytes)
	if err := req.ParseMultipartForm(64 << 20); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid scan request: " + err.Error()})
		return
	}
	if req.MultipartForm != nil {
		defer req.MultipartForm.RemoveAll()
	}
	rawSpec := req.FormValue("spec")
	if rawSpec == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing scan spec"})
		return
	}
	if len(rawSpec) > scanapi.MaxSpecBytes {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "scan spec is too large"})
		return
	}
	var spec scanapi.Spec
	if err := json.Unmarshal([]byte(rawSpec), &spec); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid scan spec"})
		return
	}
	if expectedScanner != "" {
		if strings.TrimSpace(spec.Scanner) == "" {
			spec.Scanner = expectedScanner
		} else if scanapi.NormalizeScannerID(spec.Scanner) != expectedScanner {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "scan spec scanner does not match endpoint"})
			return
		}
	}
	spec, err := scanapi.NormalizeSpec(spec)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	tempRoot, err := os.MkdirTemp("", "purplepanther-scan-*")
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "create scan workspace"})
		return
	}
	defer os.RemoveAll(tempRoot)
	_ = os.Chmod(tempRoot, 0o755)
	workspaceDir := filepath.Join(tempRoot, "workspace")
	if err := extractScanUpload(req, workspaceDir, r.opts.UploadLimits); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid workspace archive: " + err.Error()})
		return
	}
	if err := makeWorkspaceReadable(workspaceDir); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "prepare scan workspace"})
		return
	}

	configDir := ""
	if spec.Config != "" {
		configDir = filepath.Join(tempRoot, "config")
		if err := os.MkdirAll(configDir, 0o755); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "prepare scanner config"})
			return
		}
		if err := os.WriteFile(filepath.Join(configDir, spec.ConfigName), []byte(spec.Config), 0o644); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "prepare scanner config"})
			return
		}
	}

	result := r.Scan(req.Context(), spec, workspaceDir, configDir)
	// Never log the spec (it can contain HMAC keys, config, or diff content).
	r.log.Info("scanner completed",
		"scanner", result.Scanner,
		"outcome", result.Outcome,
		"retryable", result.Retryable,
		"duration_ms", result.DurationMS,
		"findings", len(result.Findings),
		"packages", len(result.Packages),
	)
	if result.Retryable && result.Outcome == scanapi.OutcomeError {
		writeJSON(w, http.StatusServiceUnavailable, result)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func extractScanUpload(req *http.Request, dest string, limits fetch.Limits) error {
	file, _, err := req.FormFile("workspace")
	if err != nil {
		file, _, err = req.FormFile("workspace.tar.gz")
	}
	if err != nil {
		return fmt.Errorf("missing workspace archive")
	}
	defer file.Close()
	return fetch.ExtractTarGz(file, dest, limits)
}

func makeWorkspaceReadable(root string) error {
	return filepath.WalkDir(root, func(current string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			return os.Chmod(current, 0o755)
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if info.Mode().IsRegular() {
			return os.Chmod(current, 0o644)
		}
		return nil
	})
}

// Scan runs one scanner container and returns its normalized result.
func (r *Runner) Scan(ctx context.Context, spec scanapi.Spec, workspaceDir, configDir string) (result scanapi.Result) {
	start := time.Now()
	defer func() {
		result.DurationMS = time.Since(start).Milliseconds()
		if result.Coverage.Status == "" {
			result.Coverage.Status = coverageStatusForOutcome(result.Outcome)
		}
		r.recordScanMetrics(result)
	}()
	originalScanner := scanapi.NormalizeScannerID(spec.Scanner)
	normalized, err := scanapi.NormalizeSpec(spec)
	if err != nil {
		result = scanErrorResult(originalScanner, err.Error())
		result.Scanner = originalScanner
		return result
	}
	spec = normalized
	timeout := r.opts.ScanTimeout
	if configured := r.opts.ScannerTimeouts[spec.Scanner]; configured > 0 {
		timeout = configured
	}
	result = r.runScanner(ctx, spec, workspaceDir, configDir, timeout)
	result.Scanner = spec.Scanner
	return result
}

func (r *Runner) runScanner(ctx context.Context, spec scanapi.Spec, workspaceDir, configDir string, timeout time.Duration) scanapi.Result {
	if _, ok := scannerExecutors[spec.Scanner]; !ok {
		return scanErrorResult(spec.Scanner, fmt.Sprintf("scanner %q is not enabled on this runner", spec.Scanner))
	}
	executor := scannerExecutors[spec.Scanner]
	image := strings.TrimSpace(r.opts.ScannerImages[spec.Scanner])
	if image == "" {
		return scanErrorResult(spec.Scanner, fmt.Sprintf("no scanner image configured for %q", spec.Scanner))
	}
	if err := validatePinnedImage(image, r.opts.RequireDigest); err != nil {
		return scanErrorResult(spec.Scanner, err.Error())
	}
	if spec.Config != "" && configDir == "" {
		return scanErrorResult(spec.Scanner, "scanner config is missing")
	}
	var extraMounts []scannerMount
	if executor.mounts != nil {
		mounts, err := executor.mounts(r.opts)
		if err != nil {
			return scanErrorResult(spec.Scanner, err.Error())
		}
		extraMounts = mounts
	}
	for _, mount := range extraMounts {
		if mount.Type == "volume" && mount.RequireExisting {
			inspectCtx, cancelInspect := context.WithTimeout(ctx, 10*time.Second)
			_, err := r.docker(inspectCtx, "volume", "inspect", mount.Source)
			cancelInspect()
			if err != nil {
				return scanErrorResult(spec.Scanner, fmt.Sprintf("required %s volume %q is not available", spec.Scanner, mount.Source))
			}
		}
	}
	if err := r.ensureImage(ctx, image); err != nil {
		return scanRetryableErrorResult(spec.Scanner, err.Error())
	}

	configPath := ""
	if spec.Config != "" {
		configPath = "/config/" + spec.ConfigName
	}
	stdin := executor.stdin(spec)
	envValues := executor.env(spec)
	envNames := make([]string, 0, len(envValues))
	for name := range envValues {
		envNames = append(envNames, name)
	}
	sort.Strings(envNames)
	extraEnv := make([]string, 0, len(envValues))
	for _, name := range envNames {
		extraEnv = append(extraEnv, name+"="+envValues[name])
	}

	name := "pp-scan-" + randomID() + "-" + spec.Scanner
	workspaceVolume := name + "-workspace"
	configVolume := ""
	setupCtx, cancelSetup := context.WithTimeout(ctx, r.opts.SetupTimeout)
	volumeLabels := []string{"--label", "purplepanther.scan=1", "--label", "purplepanther.scanner=" + spec.Scanner}
	if _, err := r.docker(setupCtx, append([]string{"volume", "create"}, append(volumeLabels, workspaceVolume)...)...); err != nil {
		cancelSetup()
		return scanRetryableErrorResult(spec.Scanner, trimDiagnostic("create scanner workspace volume: "+err.Error()))
	}
	r.trackVolume(workspaceVolume)
	if configPath != "" {
		configVolume = name + "-config"
		if _, err := r.docker(setupCtx, append([]string{"volume", "create"}, append(volumeLabels, configVolume)...)...); err != nil {
			_, _ = r.docker(setupCtx, "volume", "rm", "-f", workspaceVolume)
			r.untrackVolume(workspaceVolume)
			cancelSetup()
			return scanRetryableErrorResult(spec.Scanner, trimDiagnostic("create scanner config volume: "+err.Error()))
		}
		r.trackVolume(configVolume)
	}
	copyName := name + "-copy"
	defer func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_, _ = r.docker(cleanupCtx, "rm", "-f", copyName)
		_, _ = r.docker(cleanupCtx, "rm", "-f", name)
		_, _ = r.docker(cleanupCtx, "volume", "rm", "-f", workspaceVolume)
		if configVolume != "" {
			_, _ = r.docker(cleanupCtx, "volume", "rm", "-f", configVolume)
		}
		r.untrackContainer(copyName)
		r.untrackContainer(name)
		r.untrackVolume(workspaceVolume)
		if configVolume != "" {
			r.untrackVolume(configVolume)
		}
	}()

	// Populate the Docker-managed volumes through a short-lived helper
	// container. The scanner container itself only ever sees the volumes
	// mounted read-only, and no host bind path is involved (works even when the
	// runner itself runs in a container with Docker socket access).
	copyArgs := []string{
		"create", "--name", copyName,
		"--label", "purplepanther.scan=1",
		"--mount", "type=volume,source=" + workspaceVolume + ",target=/workspace",
	}
	if configVolume != "" {
		copyArgs = append(copyArgs, "--mount", "type=volume,source="+configVolume+",target=/config")
	}
	copyArgs = append(copyArgs, "--entrypoint", "/bin/true", image)
	if _, err := r.docker(setupCtx, copyArgs...); err != nil {
		cancelSetup()
		return scanRetryableErrorResult(spec.Scanner, trimDiagnostic("prepare scanner workspace volume: "+err.Error()))
	}
	r.trackContainer(copyName)
	if _, err := r.docker(setupCtx, "cp", workspaceDir+"/.", copyName+":/workspace"); err != nil {
		cancelSetup()
		return scanRetryableErrorResult(spec.Scanner, trimDiagnostic("copy scanner workspace: "+err.Error()))
	}
	if configPath != "" {
		if _, err := r.docker(setupCtx, "cp", configDir+"/.", copyName+":/config"); err != nil {
			cancelSetup()
			return scanRetryableErrorResult(spec.Scanner, trimDiagnostic("copy scanner config: "+err.Error()))
		}
	}
	if _, err := r.docker(setupCtx, "rm", "-f", copyName); err != nil {
		cancelSetup()
		return scanRetryableErrorResult(spec.Scanner, trimDiagnostic("remove scanner copy helper: "+err.Error()))
	}
	r.untrackContainer(copyName)

	createArgs := containerHardeningArgs(name)
	createArgs = append(createArgs,
		"--label", "purplepanther.scan=1",
		"--label", "purplepanther.scanner="+spec.Scanner,
		"--network", "none",
		"--workdir", "/workspace",
		"-e", "NO_COLOR=1",
	)
	if stdin != "" {
		createArgs = append(createArgs, "--interactive")
	}
	// Pass non-secret environment values by name so Docker reads them from the
	// CLI environment rather than exposing them in the recorded argument list.
	for _, envName := range envNames {
		createArgs = append(createArgs, "-e", envName)
	}
	for _, mount := range extraMounts {
		spec := "type=" + mount.Type + ",source=" + mount.Source + ",target=" + mount.Target
		if mount.ReadOnly {
			spec += ",readonly"
		}
		createArgs = append(createArgs, "--mount", spec)
	}
	if configPath != "" {
		createArgs = append(createArgs,
			"--mount", "type=volume,source="+configVolume+",target=/config,readonly",
		)
	}
	createArgs = append(createArgs,
		"--mount", "type=volume,source="+workspaceVolume+",target=/workspace,readonly",
	)
	createArgs = append(createArgs, image)
	createArgs = append(createArgs, executor.buildArgs(spec, configPath)...)

	_, err := r.dockerWithEnv(setupCtx, extraEnv, createArgs...)
	if err != nil {
		cancelSetup()
		return scanRetryableErrorResult(spec.Scanner, trimDiagnostic("create scanner container: "+err.Error()))
	}
	r.trackContainer(name)
	cancelSetup()

	scanCtx, cancelScan := context.WithTimeout(ctx, timeout)
	defer cancelScan()
	startArgs := []string{"start", "-a"}
	if stdin != "" {
		startArgs = append(startArgs, "-i")
	}
	startArgs = append(startArgs, name)
	cmd := exec.CommandContext(scanCtx, r.opts.DockerBinary, startArgs...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	stdout := newCappedOutput(r.opts.MaxScanOutputBytes)
	stderr := newCappedOutput(maxScannerStderrSize)
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	cmd.WaitDelay = 5 * time.Second
	runErr := cmd.Run()
	if errors.Is(scanCtx.Err(), context.DeadlineExceeded) {
		return scanTimeoutResult(spec.Scanner, timeout)
	}
	if ctx.Err() != nil {
		return scanErrorResult(spec.Scanner, "scan request cancelled")
	}
	exitCode := 0
	if runErr != nil {
		if code, ok := r.containerExitCode(ctx, name); ok {
			exitCode = code
		} else {
			message := strings.TrimSpace(stderr.String())
			if message == "" {
				message = runErr.Error()
			}
			return scanRetryableErrorResult(spec.Scanner, trimDiagnostic("start scanner container: "+message))
		}
	}
	if stdout.Overflow() {
		return scanErrorResult(spec.Scanner, fmt.Sprintf("scanner output exceeded %d bytes", r.opts.MaxScanOutputBytes))
	}
	result := executor.parse(spec, stdout.String(), stderr.String(), exitCode)
	if result.ScannerVersion == "" {
		if version := r.scannerImageVersion(ctx, image); version != "" {
			result.ScannerVersion = version
		}
	}
	return result
}

func (r *Runner) containerExitCode(ctx context.Context, name string) (int, bool) {
	inspectCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, err := r.docker(inspectCtx, "inspect", "--format", "{{.State.Status}} {{.State.ExitCode}}", name)
	if err != nil {
		return 0, false
	}
	fields := strings.Fields(strings.TrimSpace(out))
	if len(fields) < 2 {
		return 0, false
	}
	if fields[0] != "exited" && fields[0] != "dead" {
		return 0, false
	}
	code, err := strconv.Atoi(fields[1])
	if err != nil {
		return 0, false
	}
	return code, true
}

func betterleaksExecutor() scannerExecutor {
	return scannerExecutor{
		id: scanapi.ScannerBetterleaks,
		buildArgs: func(spec scanapi.Spec, configPath string) []string {
			var args []string
			switch spec.Mode {
			case scanapi.ModeDiff:
				args = []string{"stdin", "--git-diff"}
			case scanapi.ModeGit:
				args = []string{"git", "/workspace"}
			default:
				args = []string{"filesystem", "/workspace"}
			}
			args = append(args,
				"--output", "-",
				"--silent",
				"--no-banner",
				"--redact",
				"--validate=false",
				"--analyze=false",
				"--no-allow-signatures",
				"--jobs", "1",
			)
			if configPath != "" {
				args = append(args, "--config", configPath)
			}
			if spec.Mode == scanapi.ModeGit && spec.HeadRevision != "" {
				revision := spec.HeadRevision
				if spec.BaseRevision != "" {
					revision = spec.BaseRevision + ".." + spec.HeadRevision
				}
				args = append(args, "--revision", revision)
			}
			if spec.Mode == scanapi.ModeGit && spec.MaxCommits > 0 {
				args = append(args, "--max-commits", strconv.Itoa(spec.MaxCommits))
			}
			return args
		},
		env: func(spec scanapi.Spec) map[string]string {
			if spec.HMACKey == "" {
				return nil
			}
			return map[string]string{"BETTERLEAKS_FINGERPRINT_HMAC_KEY": spec.HMACKey}
		},
		stdin: func(spec scanapi.Spec) string {
			if spec.Mode == scanapi.ModeDiff {
				return spec.Diff
			}
			return ""
		},
		parse: parseBetterleaksResult,
	}
}

func parseBetterleaksResult(spec scanapi.Spec, stdout, stderr string, exitCode int) scanapi.Result {
	if exitCode != 0 && exitCode != 1 {
		message := strings.TrimSpace(stderr)
		if message == "" {
			message = fmt.Sprintf("betterleaks exited with code %d", exitCode)
		}
		return scanErrorResult(scanapi.ScannerBetterleaks, trimDiagnostic(message))
	}
	parsed, err := betterleaks.ParseReport([]byte(stdout), "/workspace")
	if err != nil {
		return scanErrorResult(scanapi.ScannerBetterleaks, "invalid betterleaks report")
	}
	result := scanapi.Result{
		Scanner:        scanapi.ScannerBetterleaks,
		Findings:       parsed.Result.Findings,
		Coverage:       parsed.Result.Coverage,
		Diagnostics:    parsed.Result.Diagnostics,
		ScannerVersion: parsed.ScannerVersion,
	}
	switch parsed.Result.Outcome {
	case scanner.OutcomeSuccess:
		result.Outcome = scanapi.OutcomeComplete
	case scanner.OutcomeIncomplete:
		result.Outcome = scanapi.OutcomeIncomplete
		result.Limitations = append(result.Limitations, "betterleaks reported incomplete scan coverage")
	case scanner.OutcomeTimeout:
		result.Outcome = scanapi.OutcomeTimeout
	default:
		result.Outcome = scanapi.OutcomeError
	}
	if result.Coverage.Status == "" {
		result.Coverage.Status = coverageStatusForOutcome(result.Outcome)
	}
	if len(result.Limitations) > 0 {
		result.Coverage.Warnings = append(result.Coverage.Warnings, result.Limitations...)
	}
	return result
}

func syftExecutor() scannerExecutor {
	return scannerExecutor{
		id: scanapi.ScannerSyft,
		buildArgs: func(_ scanapi.Spec, _ string) []string {
			return []string{"/workspace", "-o", "syft-json", "-q"}
		},
		env: func(_ scanapi.Spec) map[string]string {
			return map[string]string{"SYFT_CHECK_FOR_APP_UPDATE": "false"}
		},
		stdin: func(_ scanapi.Spec) string { return "" },
		parse: parseSyftResult,
	}
}

func parseSyftResult(_ scanapi.Spec, stdout, stderr string, exitCode int) scanapi.Result {
	if exitCode != 0 {
		message := strings.TrimSpace(stderr)
		if message == "" {
			message = fmt.Sprintf("syft exited with code %d", exitCode)
		}
		return scanErrorResult(scanapi.ScannerSyft, trimDiagnostic(message))
	}
	packages, err := sca.ParseSyftJSON([]byte(stdout), "syft")
	if err != nil {
		return scanErrorResult(scanapi.ScannerSyft, "invalid syft report")
	}
	return scanapi.Result{
		Scanner:        scanapi.ScannerSyft,
		Outcome:        scanapi.OutcomeComplete,
		Packages:       packages,
		Coverage:       scanner.Coverage{Status: "complete"},
		ScannerVersion: syftVersion(stdout),
	}
}

func syftVersion(stdout string) string {
	var document struct {
		Descriptor struct {
			Version string `json:"version"`
		} `json:"descriptor"`
	}
	if err := json.Unmarshal([]byte(stdout), &document); err != nil {
		return ""
	}
	return strings.TrimSpace(document.Descriptor.Version)
}

func osvScannerExecutor() scannerExecutor {
	return scannerExecutor{
		id: scanapi.ScannerOSV,
		buildArgs: func(_ scanapi.Spec, _ string) []string {
			return []string{
				"scan", "source",
				"--offline",
				"--recursive",
				"--format", "json",
				"--allow-no-lockfiles",
				"/workspace",
			}
		},
		env: func(_ scanapi.Spec) map[string]string {
			return map[string]string{"OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY": "/osv-db"}
		},
		stdin: func(_ scanapi.Spec) string { return "" },
		mounts: func(opts Options) ([]scannerMount, error) {
			volume := strings.TrimSpace(opts.ScannerOSVDBVolume)
			if volume == "" {
				return nil, fmt.Errorf("osv-scanner offline database volume is not configured")
			}
			return []scannerMount{
				{Type: "volume", Source: volume, Target: "/osv-db", ReadOnly: true, RequireExisting: true},
			}, nil
		},
		parse: parseOSVScannerResult,
	}
}

func parseOSVScannerResult(_ scanapi.Spec, stdout, stderr string, exitCode int) scanapi.Result {
	if exitCode != 0 && exitCode != 1 {
		message := strings.TrimSpace(stderr)
		if message == "" {
			message = fmt.Sprintf("osv-scanner exited with code %d", exitCode)
		}
		return scanErrorResult(scanapi.ScannerOSV, trimDiagnostic(message))
	}
	parsed, err := sca.ParseOSVScannerJSON([]byte(stdout), "/workspace")
	if err != nil {
		return scanErrorResult(scanapi.ScannerOSV, "invalid osv-scanner report")
	}
	findings := make([]scanner.Finding, 0, len(parsed.Findings))
	for _, finding := range parsed.Findings {
		findings = append(findings, finding.ToFinding())
	}
	limitations := sca.OSVScannerStderrLimitations(stderr, len(findings))
	outcome := scanapi.OutcomeComplete
	if len(limitations) > 0 {
		outcome = scanapi.OutcomeIncomplete
	}
	coverage := scanner.Coverage{
		Status:       coverageStatusForOutcome(outcome),
		FilesScanned: len(parsed.Files),
		Warnings:     append([]string(nil), limitations...),
	}
	return scanapi.Result{
		Scanner:     scanapi.ScannerOSV,
		Outcome:     outcome,
		Findings:    findings,
		Packages:    parsed.Packages,
		Coverage:    coverage,
		Limitations: limitations,
	}
}

func scanErrorResult(scannerID, message string) scanapi.Result {
	return scanErrorResultWithRetry(scannerID, message, false)
}

func scanRetryableErrorResult(scannerID, message string) scanapi.Result {
	return scanErrorResultWithRetry(scannerID, message, true)
}

func scanErrorResultWithRetry(scannerID, message string, retryable bool) scanapi.Result {
	message = trimDiagnostic(message)
	return scanapi.Result{
		Scanner:     scannerID,
		Outcome:     scanapi.OutcomeError,
		Coverage:    scanner.Coverage{Status: "error", Warnings: []string{message}},
		Limitations: []string{message},
		Diagnostics: []string{message},
		Retryable:   retryable,
	}
}

func scanTimeoutResult(scannerID string, timeout time.Duration) scanapi.Result {
	message := fmt.Sprintf("scanner timed out after %s", timeout)
	return scanapi.Result{
		Scanner:     scannerID,
		Outcome:     scanapi.OutcomeTimeout,
		Coverage:    scanner.Coverage{Status: "timeout", Warnings: []string{message}},
		Limitations: []string{message},
		Diagnostics: []string{message},
	}
}

func coverageStatusForOutcome(outcome scanapi.Outcome) string {
	switch outcome {
	case scanapi.OutcomeComplete:
		return "complete"
	case scanapi.OutcomeIncomplete:
		return "incomplete"
	case scanapi.OutcomeTimeout:
		return "timeout"
	default:
		return "error"
	}
}

func trimDiagnostic(value string) string {
	value = strings.TrimSpace(value)
	if len(value) > 500 {
		return value[:500] + "..."
	}
	return value
}
