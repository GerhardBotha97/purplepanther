package worker

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/purplepanther/purplepanther/internal/fetch"
)

// downloadAndExtractRevision downloads a GitHub tarball for one revision and
// extracts it into destination, replacing any partial previous attempt.
func (w *worker) downloadAndExtractRevision(ctx context.Context, owner, repo, ref, token, destination string) error {
	if err := os.RemoveAll(destination); err != nil {
		return fmt.Errorf("reset revision workspace: %w", err)
	}
	if err := os.MkdirAll(destination, 0o750); err != nil {
		return fmt.Errorf("create revision workspace: %w", err)
	}
	tarball, err := os.CreateTemp("", "purplepanther-revision-*.tar.gz")
	if err != nil {
		return fmt.Errorf("create revision tarball temp file: %w", err)
	}
	tarballPath := tarball.Name()
	defer os.Remove(tarballPath)
	if err := w.opts.GitHub.DownloadTarball(ctx, owner, repo, ref, token, tarball); err != nil {
		_ = tarball.Close()
		_ = os.RemoveAll(destination)
		return fmt.Errorf("download revision tarball: %w", err)
	}
	if err := tarball.Close(); err != nil {
		_ = os.RemoveAll(destination)
		return fmt.Errorf("close revision tarball: %w", err)
	}
	archive, err := os.Open(tarballPath)
	if err != nil {
		_ = os.RemoveAll(destination)
		return fmt.Errorf("open revision tarball: %w", err)
	}
	extractErr := fetch.ExtractTarGz(archive, destination, fetch.DefaultLimits)
	_ = archive.Close()
	if extractErr != nil {
		_ = os.RemoveAll(destination)
		return fmt.Errorf("extract revision tarball: %w", extractErr)
	}
	return nil
}

// fetchRevisionWorkspace downloads and extracts a revision from owner/repo.
func (w *worker) fetchRevisionWorkspace(ctx context.Context, owner, repo, sha, token, workspace string) error {
	return w.downloadAndExtractRevision(ctx, owner, repo, sha, token, workspace)
}

func splitRepoFullName(value string) (string, string) {
	parts := strings.SplitN(strings.TrimSpace(value), "/", 2)
	if len(parts) != 2 {
		return "", ""
	}
	return strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1])
}

// fetchPullRequestRevisionWorkspace fetches a pull request head revision while
// handling fork pull requests whose head commit is not reachable in the base
// repository. It tries the fork repository itself, the base repository's head
// SHA, the base repository's pull request ref, and finally resolves the head
// repository through the pull request API when the job payload did not carry
// fork metadata.
func (w *worker) fetchPullRequestRevisionWorkspace(ctx context.Context, log *slog.Logger, baseOwner, baseRepo string, number int, headSHA, headOwner, headName, headFull, token, workspace string) (string, error) {
	if strings.TrimSpace(headSHA) == "" {
		return "", fmt.Errorf("pull request head revision is empty")
	}
	baseFull := strings.ToLower(strings.TrimSpace(baseOwner) + "/" + strings.TrimSpace(baseRepo))
	if headOwner == "" || headName == "" {
		headOwner, headName = splitRepoFullName(headFull)
	}
	if headOwner != "" && headName != "" && headFull == "" {
		headFull = headOwner + "/" + headName
	}
	type attempt struct {
		owner, repo, ref, label string
	}
	tried := map[string]bool{}
	var attempts []attempt
	addAttempt := func(owner, repo, ref, label string) bool {
		owner, repo, ref = strings.TrimSpace(owner), strings.TrimSpace(repo), strings.TrimSpace(ref)
		if owner == "" || repo == "" || ref == "" {
			return false
		}
		key := strings.ToLower(owner+"/"+repo) + "@" + ref
		if tried[key] {
			return false
		}
		tried[key] = true
		attempts = append(attempts, attempt{owner: owner, repo: repo, ref: ref, label: label})
		return true
	}
	forkRepo := strings.ToLower(strings.TrimSpace(headFull))
	if headOwner != "" && headName != "" && forkRepo != "" && forkRepo != baseFull {
		addAttempt(headOwner, headName, headSHA, "fork:"+headOwner+"/"+headName)
		addAttempt(headOwner, headName, fmt.Sprintf("refs/pull/%d/head", number), "fork-pr-ref:"+headOwner+"/"+headName)
	}
	addAttempt(baseOwner, baseRepo, headSHA, "base-sha")
	if number > 0 {
		addAttempt(baseOwner, baseRepo, fmt.Sprintf("refs/pull/%d/head", number), "base-pr-ref")
	}

	var failures []string
	tryAttempts := func(start int) (string, bool) {
		for i := start; i < len(attempts); i++ {
			item := attempts[i]
			if err := w.downloadAndExtractRevision(ctx, item.owner, item.repo, item.ref, token, workspace); err != nil {
				message := err.Error()
				if len(message) > 300 {
					message = message[:300] + "..."
				}
				failures = append(failures, item.label+": "+message)
				log.Debug("pull request revision fetch attempt failed", "source", item.label, "error", err)
				continue
			}
			return item.label, true
		}
		return "", false
	}
	if source, ok := tryAttempts(0); ok {
		return source, nil
	}
	// Resolve fork metadata from the PR API when not present in the payload
	// (for example, jobs queued before fork metadata was recorded) or when the
	// payload only carried partial fork information.
	start := len(attempts)
	if w.opts.GitHub != nil && number > 0 {
		pr, err := w.opts.GitHub.GetPullRequest(ctx, baseOwner, baseRepo, number, token)
		if err != nil {
			failures = append(failures, "pull request metadata: "+err.Error())
		} else if pr.Head.Repo != nil {
			full := strings.TrimSpace(pr.Head.Repo.FullName)
			owner, name := splitRepoFullName(full)
			if owner == "" && pr.Head.Repo.Owner.Login != "" && pr.Head.Repo.Name != "" {
				owner, name = pr.Head.Repo.Owner.Login, pr.Head.Repo.Name
			}
			if full == "" && owner != "" && name != "" {
				full = owner + "/" + name
			}
			if owner != "" && name != "" && strings.ToLower(full) != baseFull {
				addAttempt(owner, name, headSHA, "fork:"+full)
				addAttempt(owner, name, pr.Head.SHA, "fork-head:"+full)
				addAttempt(owner, name, fmt.Sprintf("refs/pull/%d/head", number), "fork-pr-ref:"+full)
			}
		}
	}
	if start < len(attempts) {
		if source, ok := tryAttempts(start); ok {
			return source, nil
		}
	}
	if len(failures) == 0 {
		return "", fmt.Errorf("no fetchable revision source for pull request #%d", number)
	}
	return "", fmt.Errorf("fetch pull request revision %s: %s", headSHA, strings.Join(failures, "; "))
}

// generateWorkspacePatch builds a standard unified patch between the baseline
// and candidate workspaces for the changed files. The patch applies with
// `git apply -p1` in any clean checkout.
func generateWorkspacePatch(ctx context.Context, baselineRoot, candidateRoot string, changedFiles []string) ([]byte, error) {
	if len(changedFiles) == 0 {
		return nil, fmt.Errorf("no changed files to build a fork remediation patch")
	}
	tempRoot, err := os.MkdirTemp("", "purplepanther-fork-patch-*")
	if err != nil {
		return nil, fmt.Errorf("create fork patch directory: %w", err)
	}
	defer os.RemoveAll(tempRoot)
	for _, rel := range changedFiles {
		clean := filepath.ToSlash(filepath.Clean(filepath.FromSlash(rel)))
		if clean == "" || clean == "." || strings.HasPrefix(clean, "../") || filepath.IsAbs(clean) {
			return nil, fmt.Errorf("invalid changed file path %q", rel)
		}
		for _, side := range []struct {
			name string
			root string
		}{{"a", baselineRoot}, {"b", candidateRoot}} {
			source := filepath.Join(side.root, filepath.FromSlash(rel))
			info, statErr := os.Lstat(source)
			if statErr != nil {
				if os.IsNotExist(statErr) {
					continue
				}
				return nil, fmt.Errorf("stat %s in %s workspace: %w", rel, side.name, statErr)
			}
			if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
				return nil, fmt.Errorf("changed file %s is not a regular file", rel)
			}
			target := filepath.Join(tempRoot, side.name, filepath.FromSlash(rel))
			if err := os.MkdirAll(filepath.Dir(target), 0o750); err != nil {
				return nil, err
			}
			data, err := os.ReadFile(source)
			if err != nil {
				return nil, fmt.Errorf("read %s: %w", rel, err)
			}
			if err := os.WriteFile(target, data, 0o640); err != nil {
				return nil, fmt.Errorf("stage %s: %w", rel, err)
			}
		}
	}
	cmd := exec.CommandContext(ctx, "git", "diff", "--no-index", "--no-color", "--no-prefix", "--", "a", "b")
	cmd.Dir = tempRoot
	var stdout bytes.Buffer
	stderr := &limitedBuffer{max: 4096}
	cmd.Stdout = &stdout
	cmd.Stderr = stderr
	err = cmd.Run()
	if err != nil {
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) || exitErr.ExitCode() != 1 {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			message := strings.TrimSpace(stderr.String())
			if message == "" {
				message = err.Error()
			}
			return nil, fmt.Errorf("generate fork patch: %s", message)
		}
	}
	patch := stdout.Bytes()
	if len(bytes.TrimSpace(patch)) == 0 {
		return nil, fmt.Errorf("remediation produced no patch differences")
	}
	return patch, nil
}

// applyWorkspacePatch applies a unified patch to a workspace directory.
func applyWorkspacePatch(ctx context.Context, workspace string, patch []byte) error {
	cmd := exec.CommandContext(ctx, "git", "apply", "--recount", "--whitespace=nowarn", "-p1")
	cmd.Dir = workspace
	cmd.Stdin = bytes.NewReader(patch)
	stderr := &limitedBuffer{max: 8192}
	cmd.Stdout = io.Discard
	cmd.Stderr = stderr
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		message := strings.TrimSpace(stderr.String())
		if message == "" {
			message = err.Error()
		}
		return fmt.Errorf("%s", message)
	}
	return nil
}
