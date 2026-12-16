package worker

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/purplepanther/purplepanther/internal/github"
)

func testRepoArchive(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, body := range files {
		header := &tar.Header{Name: "repo-head/" + name, Mode: 0o644, Size: int64(len(body))}
		if err := tw.WriteHeader(header); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestFetchPullRequestRevisionWorkspaceResolvesForkFromAPI(t *testing.T) {
	tarball := testRepoArchive(t, map[string]string{"app.go": "package main\n"})
	var paths []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		switch r.URL.Path {
		case "/repos/base/repo/tarball/headsha":
			http.NotFound(w, r)
		case "/repos/base/repo/pulls/7":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"number": 7,
				"head": map[string]any{
					"sha": "headsha", "ref": "feature",
					"repo": map[string]any{"full_name": "fork/repo", "name": "repo", "owner": map[string]string{"login": "fork"}},
				},
				"base": map[string]any{"sha": "basesha", "ref": "main", "repo": map[string]any{"full_name": "base/repo"}},
			})
		case "/repos/fork/repo/tarball/headsha":
			_, _ = w.Write(tarball)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	w := &worker{opts: Options{
		GitHub:       &github.Client{BaseURL: server.URL, APIVersion: "2022-11-28", UserAgent: "test", HTTP: server.Client()},
		WorkspaceDir: t.TempDir(),
	}}
	workspace := filepath.Join(t.TempDir(), "workspace")
	source, err := w.fetchPullRequestRevisionWorkspace(context.Background(), slog.New(slog.NewTextHandler(io.Discard, nil)), "base", "repo", 7, "headsha", "", "", "", "token", workspace)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(source, "fork:") {
		t.Fatalf("source = %q, want fork source", source)
	}
	data, err := os.ReadFile(filepath.Join(workspace, "app.go"))
	if err != nil || string(data) != "package main\n" {
		t.Fatalf("fork workspace content = %q, err=%v", data, err)
	}
}

func TestFetchPullRequestRevisionWorkspaceUsesBasePullRefFallback(t *testing.T) {
	tarball := testRepoArchive(t, map[string]string{"fallback.txt": "ok\n"})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/fork/repo/tarball/headsha":
			http.NotFound(w, r)
		case "/repos/base/repo/tarball/headsha":
			http.NotFound(w, r)
		case "/repos/base/repo/tarball/refs/pull/7/head":
			_, _ = w.Write(tarball)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	w := &worker{opts: Options{
		GitHub:       &github.Client{BaseURL: server.URL, APIVersion: "2022-11-28", UserAgent: "test", HTTP: server.Client()},
		WorkspaceDir: t.TempDir(),
	}}
	workspace := filepath.Join(t.TempDir(), "workspace")
	source, err := w.fetchPullRequestRevisionWorkspace(context.Background(), slog.New(slog.NewTextHandler(io.Discard, nil)), "base", "repo", 7, "headsha", "fork", "repo", "fork/repo", "token", workspace)
	if err != nil {
		t.Fatal(err)
	}
	if source != "base-pr-ref" {
		t.Fatalf("source = %q, want base-pr-ref", source)
	}
	if data, err := os.ReadFile(filepath.Join(workspace, "fallback.txt")); err != nil || string(data) != "ok\n" {
		t.Fatalf("fallback workspace content = %q, err=%v", data, err)
	}
}

func TestGenerateAndApplyForkPatch(t *testing.T) {
	root := t.TempDir()
	baseline := filepath.Join(root, "baseline")
	candidate := filepath.Join(root, "candidate")
	base := filepath.Join(root, "base")
	for _, dir := range []string{filepath.Join(baseline, "apps"), filepath.Join(candidate, "apps"), filepath.Join(base, "apps")} {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			t.Fatal(err)
		}
	}
	original := "{\n  \"lodash\": \"4.17.20\",\n  \"other\": \"1.0.0\"\n}\n"
	fixed := "{\n  \"lodash\": \"4.17.21\",\n  \"other\": \"1.0.0\"\n}\n"
	for _, dir := range []string{baseline, base} {
		if err := os.WriteFile(filepath.Join(dir, "apps", "package-lock.json"), []byte(original), 0o640); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(candidate, "apps", "package-lock.json"), []byte(fixed), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(base, "README.md"), []byte("base branch file\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	patch, err := generateWorkspacePatch(context.Background(), baseline, candidate, []string{"apps/package-lock.json"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(patch), "--- a/apps/package-lock.json") || !strings.Contains(string(patch), "4.17.21") {
		t.Fatalf("unexpected patch:\n%s", patch)
	}
	if err := applyWorkspacePatch(context.Background(), base, patch); err != nil {
		t.Fatal(err)
	}
	updated, err := os.ReadFile(filepath.Join(base, "apps", "package-lock.json"))
	if err != nil {
		t.Fatal(err)
	}
	if string(updated) != fixed {
		t.Fatalf("patched file = %q, want %q", updated, fixed)
	}
	if data, err := os.ReadFile(filepath.Join(base, "README.md")); err != nil || string(data) != "base branch file\n" {
		t.Fatalf("unrelated base file changed: %q err=%v", data, err)
	}
	// Applying a patch against a diverged base must fail rather than silently
	// overwrite unrelated content.
	diverged := filepath.Join(root, "diverged")
	if err := os.MkdirAll(filepath.Join(diverged, "apps"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(diverged, "apps", "package-lock.json"), []byte("{\n  \"different\": true\n}\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := applyWorkspacePatch(context.Background(), diverged, patch); err == nil {
		t.Fatal("patch should fail against a diverged base workspace")
	}
}
