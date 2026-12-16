// Package verify defines the shared contract between PurplePanther's worker
// and its self-hosted verification runner.
package verify

import (
	"archive/tar"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/purplepanther/purplepanther/internal/fetch"
)

// Project is one trusted verification project configuration.
type Project struct {
	Path     string   `json:"path"`
	Runner   string   `json:"runner"`
	Commands []string `json:"commands"`
	// Network allows operator-configured dependency installation/tests to use
	// Docker's bridge network. The default is an isolated network=none run.
	Network bool `json:"network,omitempty"`
}

// Config is the per-repository verification runner configuration.
type Config struct {
	RepositoryID string    `json:"repository_id,omitempty"`
	Enabled      bool      `json:"enabled"`
	Projects     []Project `json:"projects"`
	UpdatedBy    string    `json:"updated_by,omitempty"`
	UpdatedAt    time.Time `json:"updated_at,omitempty"`
}

// Spec is the runner request payload.
type Spec struct {
	RemediationID string    `json:"remediation_id,omitempty"`
	ScanRunID     string    `json:"scan_run_id,omitempty"`
	Repository    string    `json:"repository,omitempty"`
	BaseRevision  string    `json:"base_revision,omitempty"`
	HeadRevision  string    `json:"head_revision,omitempty"`
	Projects      []Project `json:"projects"`
}

// CommandResult records one command executed inside a temporary runner
// container.
type CommandResult struct {
	Project      string `json:"project"`
	Runner       string `json:"runner"`
	Command      string `json:"command"`
	Status       string `json:"status"` // passed, failed, timeout, error
	ExitCode     int    `json:"exit_code"`
	DurationMS   int64  `json:"duration_ms"`
	OutputDigest string `json:"output_digest,omitempty"`
	Output       string `json:"output,omitempty"`
}

// PhaseResult records the baseline or candidate phase.
type PhaseResult struct {
	Status   string          `json:"status"` // passed, failed, skipped
	Commands []CommandResult `json:"commands,omitempty"`
}

// Result is the complete verification outcome from the runner.
type Result struct {
	Status    string      `json:"status"` // passed, failed, baseline_failed, error
	Summary   string      `json:"summary,omitempty"`
	Baseline  PhaseResult `json:"baseline"`
	Candidate PhaseResult `json:"candidate"`
	Error     string      `json:"error,omitempty"`
}

// Run is a persisted verification outcome attached to a remediation or a
// standalone pull request scan.
type Run struct {
	ID            string    `json:"id"`
	RepositoryID  string    `json:"repository_id"`
	RemediationID string    `json:"remediation_id,omitempty"`
	ScanRunID     string    `json:"scan_run_id,omitempty"`
	Trigger       string    `json:"trigger,omitempty"`
	BaseRevision  string    `json:"base_revision,omitempty"`
	HeadRevision  string    `json:"head_revision,omitempty"`
	Status        string    `json:"status"`
	Summary       string    `json:"summary"`
	Result        Result    `json:"result,omitempty"`
	CreatedAt     time.Time `json:"created_at"`
}

// ValidRunner reports whether a runner key is supported.
func ValidRunner(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "python", "node", "go", "rust":
		return true
	default:
		return false
	}
}

// CleanProjectPath validates and normalizes a repository-relative project path.
func CleanProjectPath(value string) (string, bool) {
	value = strings.TrimSpace(strings.ReplaceAll(value, "\\", "/"))
	if value == "" || strings.ContainsRune(value, '\x00') {
		return "", false
	}
	if strings.HasPrefix(value, "/") {
		return "", false
	}
	clean := path.Clean(value)
	if clean == "" || clean == ".." || strings.HasPrefix(clean, "../") {
		return "", false
	}
	return clean, true
}

// NormalizeAndValidateProjects validates operator-configured projects and
// returns normalized paths/runner names.
func NormalizeAndValidateProjects(projects []Project) ([]Project, error) {
	if len(projects) == 0 {
		return nil, fmt.Errorf("at least one verification project is required")
	}
	if len(projects) > 20 {
		return nil, fmt.Errorf("at most 20 verification projects are allowed")
	}
	out := make([]Project, 0, len(projects))
	for i, project := range projects {
		cleanPath, ok := CleanProjectPath(project.Path)
		if !ok {
			return nil, fmt.Errorf("project %d has an invalid path", i+1)
		}
		runner := strings.ToLower(strings.TrimSpace(project.Runner))
		if !ValidRunner(runner) {
			return nil, fmt.Errorf("project %d has unsupported runner %q", i+1, project.Runner)
		}
		if len(project.Commands) == 0 {
			return nil, fmt.Errorf("project %d must contain at least one command", i+1)
		}
		if len(project.Commands) > 20 {
			return nil, fmt.Errorf("project %d has too many commands", i+1)
		}
		commands := make([]string, 0, len(project.Commands))
		for j, command := range project.Commands {
			command = strings.TrimSpace(command)
			if command == "" {
				return nil, fmt.Errorf("project %d command %d is empty", i+1, j+1)
			}
			if len(command) > 2000 || strings.ContainsRune(command, '\x00') {
				return nil, fmt.Errorf("project %d command %d is invalid", i+1, j+1)
			}
			commands = append(commands, command)
		}
		out = append(out, Project{
			Path:     cleanPath,
			Runner:   runner,
			Commands: commands,
			Network:  project.Network,
		})
	}
	return out, nil
}

// ValidateProjects checks already-stored projects without rewriting them.
func ValidateProjects(projects []Project) error {
	_, err := NormalizeAndValidateProjects(projects)
	return err
}

// Summarize describes a verification result in one line.
func Summarize(result Result) string {
	baselinePassed, baselineTotal := commandCounts(result.Baseline)
	candidatePassed, candidateTotal := commandCounts(result.Candidate)
	switch result.Status {
	case "passed":
		return fmt.Sprintf("Baseline passed (%d/%d commands); candidate passed (%d/%d commands).", baselinePassed, baselineTotal, candidatePassed, candidateTotal)
	case "baseline_failed":
		return fmt.Sprintf("Baseline failed (%d/%d commands passed); candidate verification skipped.", baselinePassed, baselineTotal)
	case "failed":
		return fmt.Sprintf("Candidate failed verification (%d/%d commands passed; baseline %d/%d).", candidatePassed, candidateTotal, baselinePassed, baselineTotal)
	default:
		if result.Error != "" {
			return result.Error
		}
		if result.Summary != "" {
			return result.Summary
		}
		return "Verification failed."
	}
}

func commandCounts(phase PhaseResult) (int, int) {
	passed := 0
	for _, command := range phase.Commands {
		if command.Status == "passed" {
			passed++
		}
	}
	return passed, len(phase.Commands)
}

// WriteWorkspaceTar streams a repository workspace as a tar archive. A
// non-empty rootPrefix places files beneath that top-level directory.
func WriteWorkspaceTar(rootDir string, dst io.Writer, rootPrefix string) error {
	return writeWorkspaceTar(rootDir, dst, rootPrefix, fetch.Limits{})
}

// WriteWorkspaceTarBounded streams a repository workspace as a tar archive
// while enforcing file count and total byte limits.
func WriteWorkspaceTarBounded(rootDir string, dst io.Writer, rootPrefix string, limits fetch.Limits) error {
	if limits.MaxFiles <= 0 && limits.MaxBytes <= 0 {
		return writeWorkspaceTar(rootDir, dst, rootPrefix, limits)
	}
	return writeWorkspaceTar(rootDir, dst, rootPrefix, limits)
}

func writeWorkspaceTar(rootDir string, dst io.Writer, rootPrefix string, limits fetch.Limits) error {
	tw := tar.NewWriter(dst)
	rootAbs, err := filepath.Abs(rootDir)
	if err != nil {
		_ = tw.Close()
		return fmt.Errorf("resolve workspace root: %w", err)
	}
	var files int
	var total int64
	walkErr := filepath.WalkDir(rootAbs, func(current string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(rootAbs, current)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		rel = filepath.ToSlash(rel)
		name := rel
		if rootPrefix != "" {
			name = path.Join(rootPrefix, rel)
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return nil
		}
		if entry.IsDir() {
			header, err := tar.FileInfoHeader(info, "")
			if err != nil {
				return err
			}
			header.Name = strings.TrimSuffix(name, "/") + "/"
			header.Uid, header.Gid, header.Uname, header.Gname = 0, 0, "", ""
			return tw.WriteHeader(header)
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		if limits.MaxFiles > 0 && files+1 > limits.MaxFiles {
			return fmt.Errorf("workspace exceeds %d files", limits.MaxFiles)
		}
		if limits.MaxBytes > 0 && total+info.Size() > limits.MaxBytes {
			return fmt.Errorf("workspace exceeds %d bytes", limits.MaxBytes)
		}
		header, err := tar.FileInfoHeader(info, "")
		if err != nil {
			return err
		}
		header.Name = name
		header.Uid, header.Gid, header.Uname, header.Gname = 0, 0, "", ""
		if err := tw.WriteHeader(header); err != nil {
			return err
		}
		file, err := os.Open(current)
		if err != nil {
			return err
		}
		written, copyErr := io.Copy(tw, file)
		closeErr := file.Close()
		files++
		total += written
		if limits.MaxBytes > 0 && total > limits.MaxBytes {
			return fmt.Errorf("workspace exceeds %d bytes", limits.MaxBytes)
		}
		if copyErr != nil {
			return copyErr
		}
		return closeErr
	})
	closeErr := tw.Close()
	if walkErr != nil {
		return walkErr
	}
	return closeErr
}
