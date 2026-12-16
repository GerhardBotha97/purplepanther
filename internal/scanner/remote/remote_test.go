package remote

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/purplepanther/purplepanther/internal/runner"
	"github.com/purplepanther/purplepanther/internal/scanapi"
	"github.com/purplepanther/purplepanther/internal/scanner"
	"github.com/purplepanther/purplepanther/internal/scanner/betterleaks"
)

const parityFixture = `{
  "schema_version": "1",
  "findings": [
    {
      "rule_id": "github-pat",
      "description": "GitHub personal access token",
      "match": {"value": "raw-secret-not-returned", "fingerprint": "hmac-sha256:abc"},
      "location": {"path": "config.txt", "start_line": 2, "end_line": 2},
      "severity": "high",
      "confidence": "high",
      "tags": ["github"]
    }
  ],
  "scan": {"state": "complete", "bytes_scanned": 1024, "num_findings": 1, "betterleaks_version": "v2.0.0"}
}`

func writeLocalBetterleaks(t *testing.T, dir string) string {
	t.Helper()
	binary := filepath.Join(dir, "betterleaks")
	script := `#!/bin/sh
cat <<'JSON'
` + parityFixture + `
JSON
exit 1
`
	if err := os.WriteFile(binary, []byte(script), 0o750); err != nil {
		t.Fatal(err)
	}
	return binary
}

func writeFakeDocker(t *testing.T, dir, outputPath string) string {
	t.Helper()
	binary := filepath.Join(dir, "docker")
	script := `#!/bin/sh
case "$1" in
  image|pull|create|rm)
    exit 0
    ;;
  start)
    cat "` + outputPath + `"
    exit 1
    ;;
  inspect)
    printf 'exited 1\n'
    exit 0
    ;;
esac
exit 0
`
	if err := os.WriteFile(binary, []byte(script), 0o750); err != nil {
		t.Fatal(err)
	}
	return binary
}

func TestSecretsAdapterLocalAndRunnerNormalizedParity(t *testing.T) {
	workspace := t.TempDir()
	if err := os.WriteFile(filepath.Join(workspace, "config.txt"), []byte("token = raw-secret-not-returned\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tools := t.TempDir()
	localBinary := writeLocalBetterleaks(t, tools)
	outputPath := filepath.Join(tools, "report.json")
	if err := os.WriteFile(outputPath, []byte(parityFixture), 0o600); err != nil {
		t.Fatal(err)
	}
	docker := writeFakeDocker(t, tools, outputPath)

	runnerService := runner.New(runner.Options{
		Token:        "token",
		DockerBinary: docker,
		ScannerImages: map[string]string{
			scanapi.ScannerBetterleaks: "purplepanther-scanner-betterleaks:local",
		},
	})
	server := httptest.NewServer(runnerService.Handler())
	defer server.Close()

	localAdapter := betterleaks.New(localBinary)
	remoteAdapter := NewSecretsAdapter(NewClient(server.URL, "token", 0))
	request := scanner.Request{RepoPath: workspace, HMACKey: "test-hmac"}

	localResult, err := localAdapter.Scan(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	remoteResult, err := remoteAdapter.Scan(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	localJSON, err := json.Marshal(localResult)
	if err != nil {
		t.Fatal(err)
	}
	remoteJSON, err := json.Marshal(remoteResult)
	if err != nil {
		t.Fatal(err)
	}
	if string(localJSON) != string(remoteJSON) {
		t.Fatalf("local and runner normalized results differ\nlocal:  %s\nremote: %s", localJSON, remoteJSON)
	}
	if localResult.Outcome != scanner.OutcomeSuccess || len(localResult.Findings) != 1 {
		t.Fatalf("unexpected result: %+v", localResult)
	}
}

func TestSecretsAdapterSendsSpecAndAuthenticates(t *testing.T) {
	workspace := t.TempDir()
	if err := os.WriteFile(filepath.Join(workspace, "app.go"), []byte("package app\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(t.TempDir(), "betterleaks.toml")
	if err := os.WriteFile(configPath, []byte("rules: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var captured scanapi.Spec
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/scan" {
			t.Errorf("path = %s", r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer token" {
			t.Errorf("authorization = %q", r.Header.Get("Authorization"))
		}
		if err := r.ParseMultipartForm(16 << 20); err != nil {
			t.Errorf("parse multipart: %v", err)
			return
		}
		if err := json.Unmarshal([]byte(r.FormValue("spec")), &captured); err != nil {
			t.Errorf("decode spec: %v", err)
			return
		}
		file, _, err := r.FormFile("workspace")
		if err != nil {
			t.Errorf("missing workspace archive: %v", err)
			return
		}
		_, _ = io.Copy(io.Discard, file)
		_ = file.Close()
		_ = json.NewEncoder(w).Encode(scanapi.Result{
			Scanner:  scanapi.ScannerBetterleaks,
			Outcome:  scanapi.OutcomeComplete,
			Coverage: scanner.Coverage{Status: "complete"},
		})
	}))
	defer server.Close()

	adapter := NewSecretsAdapter(NewClient(server.URL, "token", 0))
	if adapter.Name() != "betterleaks" {
		t.Fatalf("name = %q", adapter.Name())
	}
	result, err := adapter.Scan(context.Background(), scanner.Request{
		RepoPath:     workspace,
		BaseRevision: "base",
		HeadRevision: "head",
		Diff:         "diff --git a/app.go b/app.go\n",
		ConfigPath:   configPath,
		HMACKey:      "hmac-key",
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.Outcome != scanner.OutcomeSuccess {
		t.Fatalf("unexpected outcome: %+v", result)
	}
	if captured.Scanner != scanapi.ScannerBetterleaks || captured.Mode != scanapi.ModeDiff {
		t.Fatalf("unexpected spec: %+v", captured)
	}
	if captured.HMACKey != "hmac-key" || captured.Config != "rules: []\n" || captured.ConfigName != "betterleaks.toml" {
		t.Fatalf("spec secret/config fields not forwarded: %+v", captured)
	}
	if !strings.Contains(captured.Diff, "app.go") {
		t.Fatalf("diff not forwarded: %+v", captured)
	}
}

func TestSecretsAdapterGitModeAndRunnerOutage(t *testing.T) {
	workspace := t.TempDir()
	if err := os.WriteFile(filepath.Join(workspace, "app.go"), []byte("package app\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseMultipartForm(16 << 20); err != nil {
			t.Errorf("parse multipart: %v", err)
			return
		}
		var spec scanapi.Spec
		if err := json.Unmarshal([]byte(r.FormValue("spec")), &spec); err != nil {
			t.Errorf("decode spec: %v", err)
			return
		}
		if spec.Mode != scanapi.ModeGit || spec.BaseRevision != "base" || spec.HeadRevision != "head" || !spec.History || spec.MaxCommits != 250 {
			t.Errorf("unexpected git spec: %+v", spec)
		}
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte("runner restarting"))
	}))
	defer server.Close()

	adapter := NewSecretsAdapter(NewClient(server.URL, "token", 0))
	_, err := adapter.Scan(context.Background(), scanner.Request{
		RepoPath:     workspace,
		BaseRevision: "base",
		HeadRevision: "head",
		History:      true,
		MaxCommits:   250,
	})
	if err == nil || !strings.Contains(err.Error(), "503") {
		t.Fatalf("expected runner outage error, got %v", err)
	}
}

func TestSecretsAdapterRecoversAfterRunnerOutage(t *testing.T) {
	workspace := t.TempDir()
	if err := os.WriteFile(filepath.Join(workspace, "app.go"), []byte("package app\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	attempts := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts++
		if attempts == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if err := r.ParseMultipartForm(16 << 20); err != nil {
			t.Errorf("parse multipart: %v", err)
			return
		}
		_ = json.NewEncoder(w).Encode(scanapi.Result{
			Scanner:  scanapi.ScannerBetterleaks,
			Outcome:  scanapi.OutcomeComplete,
			Coverage: scanner.Coverage{Status: "complete"},
		})
	}))
	defer server.Close()
	adapter := NewSecretsAdapter(NewClient(server.URL, "token", 0))
	if _, err := adapter.Scan(context.Background(), scanner.Request{RepoPath: workspace}); err == nil {
		t.Fatal("first attempt should fail so the durable worker job retries")
	}
	result, err := adapter.Scan(context.Background(), scanner.Request{RepoPath: workspace})
	if err != nil {
		t.Fatalf("retry should succeed: %v", err)
	}
	if result.Outcome != scanner.OutcomeSuccess || attempts != 2 {
		t.Fatalf("unexpected retry result: attempts=%d outcome=%s", attempts, result.Outcome)
	}
}

func TestSecretsAdapterRequiresRepositoryAndConfigExists(t *testing.T) {
	adapter := NewSecretsAdapter(NewClient("http://127.0.0.1:1", "token", 0))
	if _, err := adapter.Scan(context.Background(), scanner.Request{}); err == nil {
		t.Fatal("missing repo path should fail")
	}
	if _, err := adapter.Scan(context.Background(), scanner.Request{
		RepoPath:   t.TempDir(),
		ConfigPath: filepath.Join(t.TempDir(), "missing.toml"),
	}); err == nil {
		t.Fatal("missing config should fail")
	}
}

func TestMapResultOutcomesAndWarnings(t *testing.T) {
	cases := []struct {
		outcome scanapi.Outcome
		want    scanner.Outcome
	}{
		{scanapi.OutcomeComplete, scanner.OutcomeSuccess},
		{scanapi.OutcomeIncomplete, scanner.OutcomeIncomplete},
		{scanapi.OutcomeTimeout, scanner.OutcomeTimeout},
		{scanapi.OutcomeError, scanner.OutcomeError},
	}
	for _, tc := range cases {
		result := MapResult(scanapi.Result{
			Outcome:     tc.outcome,
			Coverage:    scanner.Coverage{Status: "x", Warnings: []string{"warn"}},
			Limitations: []string{"warn", "limit"},
		})
		if result.Outcome != tc.want {
			t.Errorf("outcome %s -> %s, want %s", tc.outcome, result.Outcome, tc.want)
		}
		if result.Findings == nil {
			t.Errorf("findings should be an empty non-nil slice")
		}
		if len(result.Coverage.Warnings) != 2 {
			t.Errorf("warnings = %v, want de-duplicated warn+limit", result.Coverage.Warnings)
		}
	}
}
