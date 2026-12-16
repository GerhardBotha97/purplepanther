package betterleaks

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/purplepanther/purplepanther/internal/scanner"
)

func TestScanParsesV2ReportAndAcceptsExitOne(t *testing.T) {
	root := t.TempDir()
	binary := filepath.Join(root, "fake-betterleaks")
	script := `#!/bin/sh
cat <<'JSON'
{
  "schema_version": "1",
  "findings": [
    {
      "rule_id": "github-pat",
      "description": "GitHub personal access token",
      "match": {"fingerprint": "hmac-sha256:abc"},
      "location": {"path": "config.go", "start_line": 12, "end_line": 12},
      "severity": "high",
      "confidence": "high",
      "tags": ["github"]
    }
  ],
  "scan": {"state": "complete", "bytes_scanned": 4096, "num_findings": 1, "betterleaks_version": "v2.0.0"}
}
JSON
exit 1
`
	if err := os.WriteFile(binary, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}

	adapter := New(binary)
	result, err := adapter.Scan(context.Background(), scanner.Request{RepoPath: root})
	if err != nil {
		t.Fatal(err)
	}
	if result.Outcome != scanner.OutcomeSuccess {
		t.Fatalf("unexpected outcome: %s", result.Outcome)
	}
	if len(result.Findings) != 1 {
		t.Fatalf("expected one finding, got %d", len(result.Findings))
	}
	finding := result.Findings[0]
	if finding.Engine != "betterleaks" || finding.RuleID != "github-pat" {
		t.Fatalf("unexpected finding: %+v", finding)
	}
	if finding.Path != "config.go" || finding.StartLine != 12 {
		t.Fatalf("unexpected location: %+v", finding)
	}
	if finding.Severity != "high" || finding.Confidence != 0.9 {
		t.Fatalf("unexpected severity/confidence: %+v", finding)
	}
	if finding.Fingerprint != "hmac-sha256:abc" {
		t.Fatalf("unexpected fingerprint: %q", finding.Fingerprint)
	}
}

func TestScanPassesHistoryAndMaxCommitsArgs(t *testing.T) {
	root := t.TempDir()
	argsFile := filepath.Join(root, "args.txt")
	binary := filepath.Join(root, "fake-betterleaks")
	script := `#!/bin/sh
printf '%s\n' "$@" > "` + argsFile + `"
cat <<'JSON'
{
  "schema_version": "1",
  "findings": [
    {
      "rule_id": "github-pat",
      "description": "GitHub token",
      "match": {"fingerprint": "hmac-sha256:hist"},
      "attributes": {"git.sha": "abc123", "git.author_name": "Dev", "git.message": "old commit"},
      "location": {"path": "config.go", "start_line": 3, "end_line": 3},
      "severity": "high",
      "confidence": "high"
    }
  ],
  "scan": {"state": "complete", "bytes_scanned": 100, "num_findings": 1, "betterleaks_version": "v2.0.2"}
}
JSON
exit 1
`
	if err := os.WriteFile(binary, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	result, err := New(binary).Scan(context.Background(), scanner.Request{
		RepoPath:   root,
		History:    true,
		MaxCommits: 25,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Findings) != 1 {
		t.Fatalf("expected one historical finding, got %+v", result)
	}
	finding := result.Findings[0]
	if finding.Commit != "abc123" || finding.Evidence["historical"] != true || finding.Evidence["commit_sha"] != "abc123" {
		t.Fatalf("missing historical evidence: %+v", finding)
	}
	if finding.Evidence["git_author_name"] != "Dev" {
		t.Fatalf("missing git attributes: %+v", finding.Evidence)
	}
	data, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatal(err)
	}
	args := string(data)
	for _, want := range []string{"git\n", "--max-commits\n25\n"} {
		if !strings.Contains(args, want) {
			t.Fatalf("betterleaks args missing %q:\n%s", want, args)
		}
	}
}

func TestScanReturnsErrorOnToolFailure(t *testing.T) {
	root := t.TempDir()
	binary := filepath.Join(root, "fake-betterleaks")
	script := "#!/bin/sh\necho 'boom' >&2\nexit 2\n"
	if err := os.WriteFile(binary, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	adapter := New(binary)
	result, err := adapter.Scan(context.Background(), scanner.Request{RepoPath: root})
	if err != nil {
		t.Fatal(err)
	}
	if result.Outcome != scanner.OutcomeError {
		t.Fatalf("unexpected outcome: %s", result.Outcome)
	}
}
