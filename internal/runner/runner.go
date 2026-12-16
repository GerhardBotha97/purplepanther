// Package runner implements PurplePanther's self-hosted verification runner.
// It receives baseline and candidate workspaces, executes trusted test
// commands inside ephemeral containers, and returns structured results.
package runner

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/purplepanther/purplepanther/internal/fetch"
	"github.com/purplepanther/purplepanther/internal/verify"
)

// Runner roles select which internal APIs a runner process serves.
const (
	RoleVerify = "verify"
	RoleScan   = "scan"
	RoleAll    = "all"
)

// ValidRole reports whether a runner role is supported.
func ValidRole(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", RoleVerify, RoleScan, RoleAll:
		return true
	default:
		return false
	}
}

// NormalizeRole normalizes a runner role, defaulting to all.
func NormalizeRole(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case RoleVerify:
		return RoleVerify
	case RoleScan:
		return RoleScan
	default:
		return RoleAll
	}
}

// Options configures the runner service.
type Options struct {
	Token          string
	Role           string
	Images         map[string]string
	DockerBinary   string
	Logger         *slog.Logger
	CommandTimeout time.Duration
	SetupTimeout   time.Duration
	Concurrency    int
	MaxOutputBytes int
	RequireDigest  bool

	// Scanner endpoint configuration.
	ScannerImages      map[string]string
	ScannerTimeouts    map[string]time.Duration
	ScannerOSVDBVolume string
	ScanConcurrency    int
	ScanTimeout        time.Duration
	MaxScanOutputBytes int
	UploadLimits       fetch.Limits
}

func validatePinnedImage(image string, requireDigest bool) error {
	if strings.TrimSpace(image) == "" {
		return fmt.Errorf("runner image is empty")
	}
	if requireDigest && !strings.Contains(image, "@sha256:") {
		return fmt.Errorf("runner image %q must be pinned by digest (@sha256:...)", image)
	}
	return nil
}

// Runner serves the internal verification and scanner HTTP APIs.
type Runner struct {
	opts    Options
	role    string
	sem     chan struct{} // verification concurrency
	scanSem chan struct{} // scanner concurrency
	log     *slog.Logger
	metrics *runnerMetrics

	readyMu sync.Mutex

	activeMu         sync.Mutex
	activeContainers map[string]struct{}
	activeVolumes    map[string]struct{}
}

// New creates a runner.
func New(opts Options) *Runner {
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	if opts.DockerBinary == "" {
		opts.DockerBinary = "docker"
	}
	if opts.CommandTimeout <= 0 {
		opts.CommandTimeout = 2 * time.Minute
	}
	if opts.SetupTimeout <= 0 {
		opts.SetupTimeout = 5 * time.Minute
	}
	if opts.Concurrency <= 0 {
		opts.Concurrency = 1
	}
	if opts.MaxOutputBytes <= 0 {
		opts.MaxOutputBytes = 16 * 1024
	}
	if opts.ScanConcurrency <= 0 {
		opts.ScanConcurrency = 1
	}
	if opts.ScanTimeout <= 0 {
		opts.ScanTimeout = 2 * time.Minute
	}
	if opts.MaxScanOutputBytes <= 0 {
		opts.MaxScanOutputBytes = 32 << 20
	}
	if opts.UploadLimits.MaxFiles <= 0 && opts.UploadLimits.MaxBytes <= 0 {
		opts.UploadLimits = fetch.DefaultLimits
	}
	role := NormalizeRole(opts.Role)
	return &Runner{
		opts:             opts,
		role:             role,
		sem:              make(chan struct{}, opts.Concurrency),
		scanSem:          make(chan struct{}, opts.ScanConcurrency),
		log:              opts.Logger,
		metrics:          newRunnerMetrics(),
		activeContainers: map[string]struct{}{},
		activeVolumes:    map[string]struct{}{},
	}
}

// Handler returns the internal runner HTTP API for the configured role.
func (r *Runner) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{
			"status":  "ok",
			"service": "purplepanther-runner",
			"role":    r.role,
		})
	})
	mux.HandleFunc("GET /readyz", r.handleReady)
	mux.HandleFunc("GET /metrics", r.handleMetrics)
	if r.role == RoleVerify || r.role == RoleAll {
		mux.HandleFunc("POST /v1/verify", r.handleVerify)
	}
	if r.role == RoleScan || r.role == RoleAll {
		mux.HandleFunc("POST /v1/scan", r.handleScan)
		mux.HandleFunc("POST /v1/scan/secrets", r.handleScanSecrets)
		mux.HandleFunc("POST /v1/scan/sbom", r.handleScanSBOM)
	}
	return mux
}

func (r *Runner) roleAllowsVerify() bool { return r.role == RoleVerify || r.role == RoleAll }
func (r *Runner) roleAllowsScan() bool   { return r.role == RoleScan || r.role == RoleAll }

func (r *Runner) handleVerify(w http.ResponseWriter, req *http.Request) {
	if !r.authorized(req) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "runner authentication required"})
		return
	}
	select {
	case r.sem <- struct{}{}:
		defer func() { <-r.sem }()
	case <-req.Context().Done():
		writeJSON(w, http.StatusRequestTimeout, map[string]string{"error": "verification request cancelled"})
		return
	}

	req.Body = http.MaxBytesReader(w, req.Body, 600<<20)
	if err := req.ParseMultipartForm(64 << 20); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid verification request: " + err.Error()})
		return
	}
	if req.MultipartForm != nil {
		defer req.MultipartForm.RemoveAll()
	}
	var spec verify.Spec
	if err := json.Unmarshal([]byte(req.FormValue("spec")), &spec); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid verification spec"})
		return
	}
	projects, err := verify.NormalizeAndValidateProjects(spec.Projects)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	spec.Projects = projects

	tempRoot, err := os.MkdirTemp("", "purplepanther-verify-*")
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "create verification workspace"})
		return
	}
	defer os.RemoveAll(tempRoot)
	baselineDir := filepath.Join(tempRoot, "baseline")
	candidateDir := filepath.Join(tempRoot, "candidate")
	if err := extractUpload(req, "baseline", baselineDir, r.opts.UploadLimits); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid baseline archive: " + err.Error()})
		return
	}
	if err := extractUpload(req, "candidate", candidateDir, r.opts.UploadLimits); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid candidate archive: " + err.Error()})
		return
	}

	result := r.Verify(req.Context(), spec, baselineDir, candidateDir)
	r.recordVerifyMetrics(result.Status)
	writeJSON(w, http.StatusOK, result)
}

func (r *Runner) authorized(req *http.Request) bool {
	if r.opts.Token == "" {
		return false
	}
	header := strings.TrimSpace(req.Header.Get("Authorization"))
	const prefix = "Bearer "
	if !strings.HasPrefix(header, prefix) {
		return false
	}
	provided := strings.TrimSpace(strings.TrimPrefix(header, prefix))
	return subtle.ConstantTimeCompare([]byte(provided), []byte(r.opts.Token)) == 1
}

func extractUpload(req *http.Request, field, dest string, limits fetch.Limits) error {
	file, _, err := req.FormFile(field)
	if err != nil {
		return fmt.Errorf("missing %s archive", field)
	}
	defer file.Close()
	return fetch.ExtractTarGz(file, dest, limits)
}

// containerHardeningArgs are the shared security flags for every ephemeral
// runner container. Callers add the labels, network mode, workdir and mounts.
func containerHardeningArgs(name string) []string {
	return []string{
		"create", "--name", name,
		"--read-only",
		"--tmpfs", "/tmp:rw,nosuid,nodev,exec,size=256m,mode=1777",
		"--user", "65534:65534",
		"--cap-drop", "ALL",
		"--security-opt", "no-new-privileges",
		"--pids-limit", "256",
		"--memory", "1g",
		"--cpus", "1",
		"-e", "HOME=/tmp",
		"-e", "TMPDIR=/tmp",
	}
}

// Verify runs the baseline and candidate test commands.
func (r *Runner) Verify(ctx context.Context, spec verify.Spec, baselineRoot, candidateRoot string) verify.Result {
	baseline, err := r.runPhase(ctx, "baseline", baselineRoot, spec.Projects)
	if err != nil {
		result := verify.Result{
			Status:    "error",
			Baseline:  baseline,
			Candidate: verify.PhaseResult{Status: "skipped"},
			Error:     err.Error(),
		}
		result.Summary = verify.Summarize(result)
		return result
	}
	if baseline.Status != "passed" {
		result := verify.Result{
			Status:    "baseline_failed",
			Baseline:  baseline,
			Candidate: verify.PhaseResult{Status: "skipped"},
		}
		result.Summary = verify.Summarize(result)
		return result
	}
	candidate, err := r.runPhase(ctx, "candidate", candidateRoot, spec.Projects)
	if err != nil {
		result := verify.Result{
			Status:    "error",
			Baseline:  baseline,
			Candidate: candidate,
			Error:     err.Error(),
		}
		result.Summary = verify.Summarize(result)
		return result
	}
	status := "passed"
	if candidate.Status != "passed" {
		status = "failed"
	}
	result := verify.Result{Status: status, Baseline: baseline, Candidate: candidate}
	result.Summary = verify.Summarize(result)
	return result
}

func (r *Runner) runPhase(ctx context.Context, label, workspace string, projects []verify.Project) (verify.PhaseResult, error) {
	phase := verify.PhaseResult{Status: "passed"}
	for index, project := range projects {
		image := strings.TrimSpace(r.opts.Images[project.Runner])
		if image == "" {
			phase.Status = "error"
			return phase, fmt.Errorf("no runner image configured for %q", project.Runner)
		}
		if err := validatePinnedImage(image, r.opts.RequireDigest); err != nil {
			phase.Status = "error"
			return phase, err
		}
		projectDir := workspace
		if project.Path != "." {
			projectDir = filepath.Join(workspace, filepath.FromSlash(project.Path))
		}
		info, err := os.Stat(projectDir)
		if err != nil || !info.IsDir() {
			phase.Status = "error"
			return phase, fmt.Errorf("project path %q is not present in the workspace", project.Path)
		}
		commands, err := r.runProject(ctx, label, index, workspace, project, image)
		phase.Commands = append(phase.Commands, commands...)
		if err != nil {
			phase.Status = "error"
			return phase, err
		}
		for _, result := range commands {
			if result.Status != "passed" {
				phase.Status = "failed"
				break
			}
		}
		if phase.Status != "passed" {
			break
		}
	}
	return phase, nil
}

func (r *Runner) runProject(ctx context.Context, phase string, index int, workspace string, project verify.Project, image string) ([]verify.CommandResult, error) {
	if err := r.ensureImage(ctx, image); err != nil {
		return nil, err
	}
	name := "pp-verify-" + randomID() + "-" + phase + "-" + fmt.Sprintf("%d", index)
	network := "none"
	if project.Network {
		network = "bridge"
	}
	createArgs := containerHardeningArgs(name)
	createArgs = append(createArgs,
		"--label", "purplepanther.verify=1",
		"--label", "purplepanther.phase="+phase,
		"--network", network,
		"--tmpfs", "/workspace:rw,nosuid,nodev,exec,size=512m,mode=1777",
		"--workdir", "/workspace",
		"-e", "GOCACHE=/tmp/gocache",
		"-e", "GOPATH=/tmp/gopath",
		"-e", "GOMODCACHE=/tmp/gomodcache",
		"-e", "CARGO_HOME=/tmp/cargo",
		"-e", "npm_config_cache=/tmp/npm",
		"-e", "PIP_CACHE_DIR=/tmp/pip",
		"-e", "PYTHONDONTWRITEBYTECODE=1",
		"-e", "CI=1",
		"--entrypoint", "sleep",
		image, "3600",
	)
	setupCtx, cancel := context.WithTimeout(ctx, r.opts.SetupTimeout)
	defer cancel()
	if _, err := r.docker(setupCtx, createArgs...); err != nil {
		return nil, fmt.Errorf("create verification container: %w", err)
	}
	r.trackContainer(name)
	defer func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cleanupCancel()
		_, _ = r.docker(cleanupCtx, "rm", "-f", name)
		r.untrackContainer(name)
	}()
	if _, err := r.docker(setupCtx, "start", name); err != nil {
		return nil, fmt.Errorf("start verification container: %w", err)
	}
	if err := r.copyWorkspace(setupCtx, name, workspace); err != nil {
		return nil, err
	}

	workdir := "/workspace"
	if project.Path != "." {
		workdir = "/workspace/" + project.Path
	}
	var results []verify.CommandResult
	for _, command := range project.Commands {
		commandCtx, commandCancel := context.WithTimeout(ctx, r.opts.CommandTimeout)
		start := time.Now()
		output := newCappedOutput(r.opts.MaxOutputBytes)
		cmd := exec.CommandContext(commandCtx, r.opts.DockerBinary,
			"exec", "--user", "65534:65534", "--workdir", workdir, name,
			"/bin/sh", "-lc", command,
		)
		cmd.Stdout = output
		cmd.Stderr = output
		err := cmd.Run()
		commandCancel()
		result := verify.CommandResult{
			Project:      project.Path,
			Runner:       project.Runner,
			Command:      command,
			DurationMS:   time.Since(start).Milliseconds(),
			OutputDigest: output.Digest(),
			Output:       output.String(),
		}
		switch {
		case err == nil:
			result.Status = "passed"
			result.ExitCode = 0
		case errors.Is(commandCtx.Err(), context.DeadlineExceeded):
			result.Status = "timeout"
			result.ExitCode = -1
		default:
			var exitErr *exec.ExitError
			if errors.As(err, &exitErr) {
				result.Status = "failed"
				result.ExitCode = exitErr.ExitCode()
			} else {
				result.Status = "error"
				result.ExitCode = -1
			}
		}
		results = append(results, result)
		if result.Status != "passed" {
			break
		}
	}
	return results, nil
}

func (r *Runner) ensureImage(ctx context.Context, image string) error {
	if _, err := r.docker(ctx, "image", "inspect", image); err == nil {
		return nil
	}
	pullCtx, cancel := context.WithTimeout(ctx, r.opts.SetupTimeout)
	defer cancel()
	if _, err := r.docker(pullCtx, "pull", image); err != nil {
		return fmt.Errorf("pull runner image %s: %w", image, err)
	}
	return nil
}

func (r *Runner) copyWorkspace(ctx context.Context, name, workspace string) error {
	pr, pw := io.Pipe()
	cmd := exec.CommandContext(ctx, r.opts.DockerBinary, "exec", "-i", "--user", "65534:65534", name, "tar", "-xf", "-", "-C", "/workspace")
	cmd.Stdin = pr
	var output cappedOutput
	output.init(4096)
	cmd.Stdout = &output
	cmd.Stderr = &output
	if err := cmd.Start(); err != nil {
		_ = pr.Close()
		_ = pw.Close()
		return fmt.Errorf("start workspace copy: %w", err)
	}
	go func() {
		if err := verify.WriteWorkspaceTar(workspace, pw, ""); err != nil {
			_ = pw.CloseWithError(err)
			return
		}
		_ = pw.Close()
	}()
	waitErr := cmd.Wait()
	_ = pr.Close()
	if waitErr != nil {
		return fmt.Errorf("copy workspace into runner container: %v (%s)", waitErr, strings.TrimSpace(output.String()))
	}
	return nil
}

func (r *Runner) docker(ctx context.Context, args ...string) (string, error) {
	return r.dockerWithEnv(ctx, nil, args...)
}

func (r *Runner) dockerWithEnv(ctx context.Context, extraEnv []string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, r.opts.DockerBinary, args...)
	if len(extraEnv) > 0 {
		cmd.Env = append(os.Environ(), extraEnv...)
	}
	output := newCappedOutput(4096)
	cmd.Stdout = output
	cmd.Stderr = output
	if err := cmd.Run(); err != nil {
		message := strings.TrimSpace(output.String())
		if message != "" {
			return "", fmt.Errorf("%v: %s", err, message)
		}
		return "", err
	}
	return output.String(), nil
}

func randomID() string {
	var buf [6]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(buf[:])
}

type cappedOutput struct {
	mu       sync.Mutex
	buf      strings.Builder
	max      int
	overflow bool
	hash     hash.Hash
}

func newCappedOutput(max int) *cappedOutput {
	output := &cappedOutput{}
	output.init(max)
	return output
}

func (c *cappedOutput) init(max int) {
	c.max = max
	c.hash = sha256.New()
}

func (c *cappedOutput) Write(data []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.hash == nil {
		c.hash = sha256.New()
	}
	_, _ = c.hash.Write(data)
	if c.buf.Len() < c.max {
		remaining := c.max - c.buf.Len()
		if len(data) > remaining {
			c.overflow = true
			c.buf.Write(data[:remaining])
		} else {
			c.buf.Write(data)
		}
	} else if len(data) > 0 {
		c.overflow = true
	}
	return len(data), nil
}

func (c *cappedOutput) String() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	value := c.buf.String()
	if c.overflow {
		value += "\n[output truncated]"
	}
	return value
}

func (c *cappedOutput) Overflow() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.overflow
}

func (c *cappedOutput) Digest() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.hash == nil {
		return ""
	}
	return hex.EncodeToString(c.hash.Sum(nil))
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
