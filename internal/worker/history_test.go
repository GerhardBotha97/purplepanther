package worker

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestResolveHistoryScanDepth(t *testing.T) {
	cases := []struct {
		configured, requested, want int
	}{
		{0, 0, 0},
		{100, 0, 100},
		{100, 25, 25},
		{0, 25, 25},
		{-1, 0, 0},
		{9000, 0, maxHistoryScanDepth},
		{0, 9000, maxHistoryScanDepth},
	}
	for _, tc := range cases {
		if got := resolveHistoryScanDepth(tc.configured, tc.requested); got != tc.want {
			t.Errorf("resolveHistoryScanDepth(%d, %d) = %d, want %d", tc.configured, tc.requested, got, tc.want)
		}
	}
}

func TestCloneGitHistoryWithLocalRepository(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	root := t.TempDir()
	origin := filepath.Join(root, "origin")
	runGit := func(dir string, args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=Test", "GIT_AUTHOR_EMAIL=test@example.com", "GIT_COMMITTER_NAME=Test", "GIT_COMMITTER_EMAIL=test@example.com")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %s: %v: %s", strings.Join(args, " "), err, out)
		}
	}
	if err := os.MkdirAll(origin, 0o755); err != nil {
		t.Fatal(err)
	}
	runGit(origin, "init", "-q")
	runGit(origin, "config", "user.email", "test@example.com")
	runGit(origin, "config", "user.name", "Test")
	if err := os.WriteFile(filepath.Join(origin, "secret.txt"), []byte("old\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(origin, "add", ".")
	runGit(origin, "commit", "-qm", "first")
	first := gitHead(t, origin)
	if err := os.WriteFile(filepath.Join(origin, "secret.txt"), []byte("new\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(origin, "add", ".")
	runGit(origin, "commit", "-qm", "second")
	runGit(origin, "branch", "-M", "main")

	originURL := "file://" + filepath.ToSlash(origin)
	shallow := filepath.Join(root, "shallow")
	if err := cloneGitHistory(context.Background(), originURL, "main", 1, "", shallow); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(filepath.Join(shallow, ".git")); err != nil || !info.IsDir() {
		t.Fatalf("clone did not create a git repository: %v", err)
	}
	cmd := exec.Command("git", "rev-list", "--count", "HEAD")
	cmd.Dir = shallow
	out, err := cmd.Output()
	if err != nil || strings.TrimSpace(string(out)) != "1" {
		t.Fatalf("shallow clone depth = %q, err=%v, want 1", out, err)
	}
	checkFirst := exec.Command("git", "cat-file", "-e", first)
	checkFirst.Dir = shallow
	if err := checkFirst.Run(); err == nil {
		t.Fatal("depth-1 clone should not contain the old commit")
	}

	if err := cloneGitHistory(context.Background(), origin, "main", 0, "", filepath.Join(root, "invalid")); err == nil {
		t.Fatal("depth 0 should be rejected")
	}
	if err := cloneGitHistory(context.Background(), origin, "main", maxHistoryScanDepth+1, "", filepath.Join(root, "invalid")); err == nil {
		t.Fatal("over-cap depth should be rejected")
	}
}

func gitHead(t *testing.T, dir string) string {
	t.Helper()
	cmd := exec.Command("git", "rev-parse", "HEAD")
	cmd.Dir = dir
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(out))
}

func TestHistoryGitEnvUsesHeaderAuthentication(t *testing.T) {
	env := historyGitEnv("secret-token")
	joined := strings.Join(env, "\n")
	if !strings.Contains(joined, "GIT_TERMINAL_PROMPT=0") || !strings.Contains(joined, "GIT_CONFIG_VALUE_0=Authorization: Basic ") {
		t.Fatalf("missing non-interactive/header config: %v", env)
	}
	if env := historyGitEnv(""); !strings.Contains(strings.Join(env, "\n"), "GIT_CONFIG_COUNT=0") {
		t.Fatal("token-less env should disable extra headers")
	}
}
