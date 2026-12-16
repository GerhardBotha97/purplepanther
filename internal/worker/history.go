package worker

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/purplepanther/purplepanther/internal/jobs"
	"github.com/purplepanther/purplepanther/internal/scanner"
	"github.com/purplepanther/purplepanther/internal/store"
)

const maxHistoryScanDepth = 5000

func resolveHistoryScanDepth(configured, requested int) int {
	if requested > 0 {
		if requested > maxHistoryScanDepth {
			return maxHistoryScanDepth
		}
		return requested
	}
	if configured <= 0 {
		return 0
	}
	if configured > maxHistoryScanDepth {
		return maxHistoryScanDepth
	}
	return configured
}

// historyGitEnv builds a git environment that never prompts and authenticates
// with the installation token through a process-local config header instead
// of embedding credentials in the clone URL or command arguments.
func historyGitEnv(token string) []string {
	env := append([]string{}, os.Environ()...)
	env = append(env, "GIT_TERMINAL_PROMPT=0", "GIT_CONFIG_NOSYSTEM=1")
	if strings.TrimSpace(token) != "" {
		auth := base64.StdEncoding.EncodeToString([]byte("x-access-token:" + strings.TrimSpace(token)))
		env = append(env,
			"GIT_CONFIG_COUNT=1",
			"GIT_CONFIG_KEY_0=http.extraHeader",
			"GIT_CONFIG_VALUE_0=Authorization: Basic "+auth,
		)
	} else {
		env = append(env, "GIT_CONFIG_COUNT=0")
	}
	return env
}

// cloneGitHistory makes a bounded shallow clone for git-history scanning.
func cloneGitHistory(ctx context.Context, repoURL, ref string, depth int, token, destination string) error {
	if depth <= 0 || depth > maxHistoryScanDepth {
		return fmt.Errorf("history depth must be between 1 and %d", maxHistoryScanDepth)
	}
	if strings.TrimSpace(repoURL) == "" {
		return fmt.Errorf("repository clone URL is empty")
	}
	if err := os.MkdirAll(filepath.Dir(destination), 0o750); err != nil {
		return fmt.Errorf("create history parent directory: %w", err)
	}
	args := []string{
		"clone", "--quiet", "--depth", strconv.Itoa(depth),
		"--no-tags", "--single-branch",
	}
	if ref := strings.TrimSpace(ref); ref != "" {
		args = append(args, "--branch", ref)
	}
	args = append(args, "--", strings.TrimSpace(repoURL), destination)
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Env = historyGitEnv(token)
	stderr := &limitedBuffer{max: 8192}
	cmd.Stdout = &limitedBuffer{max: 8192}
	cmd.Stderr = stderr
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return fmt.Errorf("clone git history: %w", ctx.Err())
		}
		message := strings.TrimSpace(stderr.String())
		if message == "" {
			message = err.Error()
		}
		return fmt.Errorf("clone git history: %s", message)
	}
	return nil
}

// limitedBuffer is a small bounded writer for capture output.
type limitedBuffer struct {
	buf []byte
	max int
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	remaining := b.max - len(b.buf)
	if remaining > 0 {
		if len(p) > remaining {
			b.buf = append(b.buf, p[:remaining]...)
		} else {
			b.buf = append(b.buf, p...)
		}
	}
	return len(p), nil
}

func (b *limitedBuffer) Bytes() []byte  { return b.buf }
func (b *limitedBuffer) String() string { return string(b.buf) }

func (w *worker) scanRepositoryHistory(ctx context.Context, log *slog.Logger, payload jobs.ScanRepository, commitSHA, token, scanRunID string, existingFingerprints map[string]bool, coverage map[string]any) (int, bool) {
	depth := resolveHistoryScanDepth(w.cfg.HistoryScanDepth, payload.HistoryDepth)
	if depth <= 0 || w.opts.GitHub == nil {
		return 0, true
	}
	started := time.Now()
	mode := strings.TrimSpace(w.opts.SecretsMode)
	if mode == "" {
		mode = "local"
	}
	historyWorkspace := filepath.Join(w.opts.WorkspaceDir, "history-"+scanRunID)
	defer os.RemoveAll(historyWorkspace)
	meta := scanExecutionMetadata{
		Mode:           mode,
		Outcome:        "error",
		CoverageStatus: "incomplete",
		HistoryDepth:   depth,
	}
	if err := cloneGitHistory(ctx, w.opts.GitHub.CloneURL(payload.Owner, payload.Repo), payload.Ref, depth, token, historyWorkspace); err != nil {
		limitation := "Git history scan could not clone the repository: " + err.Error()
		meta.Limitations = []string{limitation}
		meta.DurationMS = time.Since(started).Milliseconds()
		addScannerCoverage(coverage, "secrets_history", meta)
		log.Warn("git history clone failed", "error", err, "depth", depth)
		return 0, false
	}
	result, err := w.opts.Secrets.Scan(ctx, scanner.Request{
		RepoPath:   historyWorkspace,
		History:    true,
		MaxCommits: depth,
		HMACKey:    w.cfg.SecretHMACKey,
	})
	if err != nil {
		limitation := "Git history scan failed: " + err.Error()
		meta.Limitations = []string{limitation}
		meta.DurationMS = time.Since(started).Milliseconds()
		addScannerCoverage(coverage, "secrets_history", meta)
		log.Warn("git history scan failed", "error", err)
		return 0, false
	}
	meta = secretsExecutionMetadata(w.opts.SecretsMode, result)
	meta.HistoryDepth = depth
	meta.DurationMS = time.Since(started).Milliseconds()
	addScannerCoverage(coverage, "secrets_history", meta)
	count := 0
	for _, finding := range result.Findings {
		if finding.Fingerprint != "" && existingFingerprints[finding.Fingerprint] {
			continue
		}
		if finding.Fingerprint != "" {
			existingFingerprints[finding.Fingerprint] = true
		}
		evidence, _ := json.Marshal(finding.Evidence)
		if _, err := w.st.UpsertFinding(ctx, payload.OrganizationID, payload.RepositoryID, scanRunID, commitSHA, store.FindingRecord{
			Engine:      "betterleaks",
			Fingerprint: finding.Fingerprint,
			Title:       finding.Title,
			Description: finding.Message,
			Severity:    finding.Severity,
			Confidence:  finding.Confidence,
			Path:        finding.Path,
			StartLine:   finding.StartLine,
			EndLine:     finding.EndLine,
			Evidence:    evidence,
		}); err != nil {
			log.Error("store historical secret finding failed", "error", err)
			continue
		}
		count++
	}
	if result.Outcome != scanner.OutcomeSuccess {
		return count, false
	}
	return count, true
}
