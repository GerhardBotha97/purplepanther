package betterleaks

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"

	"github.com/purplepanther/purplepanther/internal/scanner"
)

// Adapter runs Betterleaks in detection-only mode.
type Adapter struct {
	Binary string
}

// New creates a Betterleaks adapter. The binary defaults to "betterleaks".
func New(binary string) *Adapter {
	if binary == "" {
		binary = "betterleaks"
	}
	return &Adapter{Binary: binary}
}

// Name implements scanner.Adapter.
func (a *Adapter) Name() string { return "betterleaks" }

// Scan implements scanner.Adapter.
func (a *Adapter) Scan(ctx context.Context, req scanner.Request) (scanner.Result, error) {
	binary := req.Binary
	if binary == "" {
		binary = a.Binary
	}
	if req.RepoPath == "" {
		return scanner.Result{}, fmt.Errorf("repository path is required")
	}

	var args []string
	switch {
	case req.Diff != "":
		args = []string{"stdin", "--git-diff"}
	case req.HeadRevision != "" || req.History:
		args = []string{"git", req.RepoPath}
	case req.RepoPath != "":
		args = []string{"filesystem", req.RepoPath}
	default:
		return scanner.Result{}, fmt.Errorf("repository path or diff is required")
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
	if req.ConfigPath != "" {
		args = append(args, "--config", req.ConfigPath)
	}
	if req.HMACKey != "" {
		args = append(args, "--hmac-key", req.HMACKey)
	}
	if req.Diff == "" && req.HeadRevision != "" {
		revision := req.HeadRevision
		if req.BaseRevision != "" {
			revision = req.BaseRevision + ".." + req.HeadRevision
		}
		args = append(args, "--revision", revision)
	}
	if req.Diff == "" && (req.History || req.HeadRevision != "") && req.MaxCommits > 0 {
		args = append(args, "--max-commits", fmt.Sprintf("%d", req.MaxCommits))
	}

	cmd := exec.CommandContext(ctx, binary, args...)
	cmd.Env = detectionOnlyEnv()
	if req.Diff != "" {
		cmd.Stdin = strings.NewReader(req.Diff)
	}
	stdout := &limitedBuffer{max: 32 * 1024 * 1024}
	stderr := &limitedBuffer{max: 64 * 1024}
	cmd.Stdout = stdout
	cmd.Stderr = stderr

	err := cmd.Run()
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return scanner.Result{Outcome: scanner.OutcomeTimeout, Coverage: scanner.Coverage{Status: "timeout"}}, nil
	}
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) && exitErr.ExitCode() == 1 {
			// Betterleaks uses exit code 1 for findings by default.
		} else {
			message := strings.TrimSpace(stderr.String())
			if message == "" {
				message = err.Error()
			}
			return scanner.Result{
				Outcome:     scanner.OutcomeError,
				Coverage:    scanner.Coverage{Status: "error", Warnings: []string{truncate(message, 500)}},
				Diagnostics: []string{truncate(message, 500)},
			}, nil
		}
	}

	parsed, err := ParseReport(stdout.Bytes(), req.RepoPath)
	if err != nil {
		return scanner.Result{
			Outcome:     scanner.OutcomeError,
			Coverage:    scanner.Coverage{Status: "error", Warnings: []string{"invalid betterleaks report"}},
			Diagnostics: []string{"invalid betterleaks report"},
		}, nil
	}
	return parsed.Result, nil
}

// ParsedReport is a normalized Betterleaks report plus the scanner version
// reported by the engine.
type ParsedReport struct {
	Result         scanner.Result
	ScannerVersion string
}

// ParseReport normalizes a Betterleaks v2 JSON report. workspaceRoot is
// stripped from finding paths (the local adapter passes the checkout path and
// the runner passes the container mount path).
func ParseReport(data []byte, workspaceRoot string) (ParsedReport, error) {
	var report report
	if err := json.Unmarshal(data, &report); err != nil {
		return ParsedReport{}, fmt.Errorf("decode betterleaks report: %w", err)
	}

	result := scanner.Result{
		Outcome:  scanner.OutcomeSuccess,
		Findings: make([]scanner.Finding, 0, len(report.Findings)),
		Coverage: scanner.Coverage{
			Status:       report.Scan.State,
			BytesScanned: report.Scan.BytesScanned,
			Warnings:     nil,
		},
	}
	if report.Scan.State == "incomplete" {
		result.Outcome = scanner.OutcomeIncomplete
	}
	prefix := strings.TrimRight(workspaceRoot, "/")
	for _, item := range report.Findings {
		findingPath := item.Location.Path
		if prefix != "" {
			findingPath = strings.TrimPrefix(findingPath, prefix+"/")
			findingPath = strings.TrimPrefix(findingPath, prefix)
		}
		findingPath = strings.TrimPrefix(findingPath, "/")
		severity := normalizeSeverity(item.Severity)
		severitySource := "engine"
		if severity == "unknown" {
			severity = "high"
			severitySource = "secret_engine_default"
		}
		evidence := map[string]any{
			"rule_id":         item.RuleID,
			"description":     item.Description,
			"tags":            item.Tags,
			"severity_source": severitySource,
		}
		commitSHA := ""
		for _, key := range []string{"git.sha", "git.blob_sha", "git.author_name", "git.author_email", "git.committer_date", "git.date", "git.message", "resource"} {
			if value, ok := item.Attributes[key]; ok && value != nil {
				if text, ok := value.(string); ok && len(text) > 500 {
					value = text[:500] + "..."
				}
				evidence["git_"+strings.ReplaceAll(strings.TrimPrefix(key, "git."), ".", "_")] = value
			}
		}
		if sha, ok := item.Attributes["git.sha"].(string); ok && strings.TrimSpace(sha) != "" {
			commitSHA = strings.TrimSpace(sha)
			evidence["historical"] = true
			evidence["commit_sha"] = commitSHA
		}
		result.Findings = append(result.Findings, scanner.Finding{
			Engine:      "betterleaks",
			RuleID:      item.RuleID,
			Title:       item.Description,
			Message:     item.Description,
			Severity:    severity,
			Confidence:  normalizeConfidence(item.Confidence),
			Path:        findingPath,
			StartLine:   item.Location.StartLine,
			EndLine:     item.Location.EndLine,
			Commit:      commitSHA,
			Fingerprint: item.Match.Fingerprint,
			Evidence:    evidence,
		})
	}
	result.ScannerVersion = report.Scan.BetterleaksVersion
	return ParsedReport{Result: result, ScannerVersion: report.Scan.BetterleaksVersion}, nil
}

type report struct {
	SchemaVersion string `json:"schema_version"`
	Findings      []struct {
		RuleID      string          `json:"rule_id"`
		Description string          `json:"description"`
		Match       match           `json:"match"`
		Attributes  map[string]any  `json:"attributes"`
		Location    location        `json:"location"`
		Severity    json.RawMessage `json:"severity"`
		Confidence  json.RawMessage `json:"confidence"`
		Tags        []string        `json:"tags"`
	} `json:"findings"`
	Scan struct {
		State              string `json:"state"`
		BytesScanned       int64  `json:"bytes_scanned"`
		NumFindings        int    `json:"num_findings"`
		BetterleaksVersion string `json:"betterleaks_version"`
	} `json:"scan"`
}

type match struct {
	Value       string `json:"value"`
	Full        string `json:"full"`
	Fingerprint string `json:"fingerprint"`
}

type location struct {
	Path      string `json:"path"`
	StartLine int    `json:"start_line"`
	EndLine   int    `json:"end_line"`
}

type limitedBuffer struct {
	buf bytes.Buffer
	max int
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	remaining := b.max - b.buf.Len()
	if remaining <= 0 {
		return len(p), nil
	}
	if len(p) > remaining {
		_, _ = b.buf.Write(p[:remaining])
		return len(p), nil
	}
	return b.buf.Write(p)
}

func (b *limitedBuffer) Bytes() []byte  { return b.buf.Bytes() }
func (b *limitedBuffer) String() string { return b.buf.String() }

func detectionOnlyEnv() []string {
	blocked := map[string]bool{
		"BETTERLEAKS_CONFIG":               true,
		"BETTERLEAKS_CONFIG_TOML":          true,
		"BETTERLEAKS_VALIDATE":             true,
		"BETTERLEAKS_ANALYZE":              true,
		"BETTERLEAKS_FINGERPRINT_HMAC_KEY": true,
	}
	var env []string
	for _, entry := range os.Environ() {
		key := strings.SplitN(entry, "=", 2)[0]
		if blocked[key] {
			continue
		}
		env = append(env, entry)
	}
	return append(env, "BETTERLEAKS_VALIDATE=false", "BETTERLEAKS_ANALYZE=false", "NO_COLOR=1")
}

func normalizeSeverity(raw json.RawMessage) string {
	var value string
	if err := json.Unmarshal(raw, &value); err == nil {
		switch strings.ToLower(value) {
		case "critical", "high", "medium", "low":
			return strings.ToLower(value)
		}
	}
	return "unknown"
}

func normalizeConfidence(raw json.RawMessage) float64 {
	var value string
	if err := json.Unmarshal(raw, &value); err == nil {
		switch strings.ToLower(value) {
		case "high":
			return 0.9
		case "medium":
			return 0.6
		case "low":
			return 0.3
		}
	}
	var number float64
	if err := json.Unmarshal(raw, &number); err == nil {
		if number > 1 {
			number /= 100
		}
		if number >= 0 && number <= 1 {
			return number
		}
	}
	return 0
}

func truncate(value string, max int) string {
	if len(value) <= max {
		return value
	}
	return value[:max] + "..."
}
