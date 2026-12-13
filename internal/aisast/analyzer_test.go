package aisast

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAnalyzerValidatesAndRedacts(t *testing.T) {
	root := t.TempDir()
	content := "package main\n\nfunc handler() {\n\t// ghp_abcdefghijklmnopqrstuvwxyz0123456789\n\tquery := \"SELECT * FROM users\"\n\t_ = query\n}\n"
	if err := os.WriteFile(filepath.Join(root, "main.go"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	diff := "diff --git a/main.go b/main.go\n--- /dev/null\n+++ b/main.go\n@@ -0,0 +1,7 @@\n+package main\n"
	response := `{
		"findings": [
			{
				"title": "SQL injection",
				"description": "User input reaches a query. Token ghp_abcdefghijklmnopqrstuvwxyz0123456789",
				"cwe": "89",
				"severity": "HIGH",
				"confidence": 92,
				"path": "main.go",
				"start_line": 4,
				"end_line": 5,
				"evidence": "query construction",
				"remediation": "Use a parameterized query."
			}
		]
	}`
	provider := &MockProvider{Response: response}
	analyzer := NewAnalyzer(provider, ProviderConfig{Name: "mock", Model: "mock"})

	result, err := analyzer.Analyze(context.Background(), Request{
		RepoRoot: root,
		Revision: "abc123",
		Diff:     diff,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Findings) != 1 {
		t.Fatalf("expected one finding, got %d", len(result.Findings))
	}
	finding := result.Findings[0]
	if finding.CWE != "CWE-89" {
		t.Fatalf("unexpected CWE: %q", finding.CWE)
	}
	if finding.Severity != SeverityHigh {
		t.Fatalf("unexpected severity: %q", finding.Severity)
	}
	if finding.Confidence != 0.92 {
		t.Fatalf("unexpected confidence: %v", finding.Confidence)
	}
	if strings.Contains(finding.Description, "ghp_") {
		t.Fatalf("expected model output to be redacted: %q", finding.Description)
	}
	if !strings.Contains(finding.Description, "[REDACTED:GITHUB_TOKEN]") {
		t.Fatalf("expected redaction marker: %q", finding.Description)
	}
}

func TestAnalyzerRejectsInvalidAnchor(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "main.go"), []byte("package main\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	response := `{"findings":[{"title":"bad","description":"bad","severity":"high","confidence":0.9,"path":"main.go","start_line":99}]}`
	analyzer := NewAnalyzer(&MockProvider{Response: response}, ProviderConfig{Name: "mock", Model: "mock"})
	result, err := analyzer.Analyze(context.Background(), Request{RepoRoot: root, Revision: "abc", Diff: "+++ b/main.go\n"})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Findings) != 0 {
		t.Fatalf("expected invalid finding to be dropped, got %d", len(result.Findings))
	}
	if result.InvalidAnchors != 1 {
		t.Fatalf("expected one invalid anchor, got %d", result.InvalidAnchors)
	}
}

func TestBuildPromptRedactsSecrets(t *testing.T) {
	root := t.TempDir()
	token := "ghp_" + strings.Repeat("a", 36)
	if err := os.WriteFile(filepath.Join(root, "config.go"), []byte("const token = \""+token+"\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	prompt, err := BuildPrompt(Request{
		RepoRoot: root,
		Revision: "abc",
		Diff:     "+++ b/config.go\n+const token = \"" + token + "\"\n",
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(prompt.User, token) {
		t.Fatal("raw token leaked into prompt")
	}
	if !strings.Contains(prompt.User, "[REDACTED:GITHUB_TOKEN]") {
		t.Fatal("expected redaction marker in prompt")
	}
}

func TestRepoRejectsTraversal(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "main.go"), []byte("package main\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	repo, err := OpenRepo(root)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := repo.ReadFile("../outside", 1024); err == nil {
		t.Fatal("expected traversal to be rejected")
	}
}

func TestVerificationPassDropsUnsupportedFinding(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "main.go"), []byte("package main\n\nfunc main() {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	discovery := `{"findings":[{"title":"Unsupported","description":"No evidence","severity":"high","confidence":0.9,"path":"main.go","start_line":3}]}`
	verification := `{"findings":[{"index":0,"verdict":"drop","confidence":0.1,"reason":"evidence does not support the claim"}]}`
	provider := &MockProvider{Responses: []string{discovery, verification}}
	analyzer := NewAnalyzer(provider, ProviderConfig{Name: "mock", Model: "mock"})
	analyzer.Verify = true
	result, err := analyzer.Analyze(context.Background(), Request{RepoRoot: root, Revision: "abc"})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Findings) != 0 {
		t.Fatalf("expected verification to drop finding, got %+v", result.Findings)
	}
	if len(result.Limitations) == 0 {
		t.Fatal("expected verification limitation")
	}
}

func TestToolLoop(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "main.go"), []byte("package main\n\nfunc main() {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	provider := &MockProvider{ToolResponses: []ToolCompletion{
		{ToolCalls: []ToolCall{{ID: "call-1", Name: "list_files", Arguments: []byte(`{"limit":10}`)}}},
		{Content: `{"findings":[{"title":"Issue","description":"Evidence","severity":"high","confidence":0.8,"path":"main.go","start_line":3}]}`},
	}}
	analyzer := NewAnalyzer(provider, ProviderConfig{Name: "mock", Model: "mock"})
	analyzer.Tools = true
	result, err := analyzer.Analyze(context.Background(), Request{RepoRoot: root, Revision: "abc"})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Findings) != 1 {
		t.Fatalf("expected one finding, got %+v", result.Findings)
	}
	if provider.Calls != 2 {
		t.Fatalf("expected two model calls, got %d", provider.Calls)
	}
}

func TestBuildPromptIncludesOperatorGuidance(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "main.go"), []byte("package main\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	prompt, err := BuildPrompt(Request{
		RepoRoot:           root,
		Revision:           "abc",
		Diff:               "+++ b/main.go\n+package main\n",
		ReviewFocus:        ReviewFocusQuality,
		ReviewInstructions: "Prioritize authorization and tenant isolation.",
		IgnoreInstructions: "Do not report test fixtures or generated clients.",
		IgnoredPaths:       []string{"testdata/**", "**/*_test.go"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(prompt.System, "security and code quality") {
		t.Fatal("expected quality review focus in prompt")
	}
	if !strings.Contains(prompt.System, "Prioritize authorization and tenant isolation.") {
		t.Fatal("expected custom review instructions in prompt")
	}
	if !strings.Contains(prompt.System, "Do not report test fixtures or generated clients.") {
		t.Fatal("expected ignore guidance in prompt")
	}
	if !strings.Contains(prompt.System, "testdata/**") {
		t.Fatal("expected ignored paths in prompt")
	}
}

func TestBuildPromptExcludesIgnoredPaths(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "generated"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "main.go"), []byte("package main\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "generated", "client.go"), []byte("package generated\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	prompt, err := BuildPrompt(Request{
		RepoRoot:     root,
		Revision:     "abc",
		Diff:         "diff --git a/main.go b/main.go\n+++ b/main.go\n+package main\n",
		IgnoredPaths: []string{"generated/**"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(prompt.User, "generated/client.go") {
		t.Fatalf("ignored path leaked into prompt: %s", prompt.User)
	}
}

func TestFilterIgnoredFindings(t *testing.T) {
	findings := []Finding{
		{Title: "kept", Path: "internal/api/handler.go"},
		{Title: "test", Path: "internal/api/handler_test.go"},
		{Title: "generated", Path: "generated/client.go"},
	}
	filtered, suppressed := FilterIgnoredFindings(findings, []string{"**/*_test.go", "generated/**"})
	if suppressed != 2 || len(filtered) != 1 || filtered[0].Title != "kept" {
		t.Fatalf("unexpected filter result: %+v suppressed=%d", filtered, suppressed)
	}
}

func TestMatchIgnoredPath(t *testing.T) {
	cases := []struct {
		file    string
		pattern string
		want    bool
	}{
		{"testdata/fixture.go", "testdata/**", true},
		{"testdata", "testdata/**", true},
		{"cmd/testdata/fixture.go", "testdata/**", false},
		{"internal/api/handler_test.go", "**/*_test.go", true},
		{"internal/api/handler.go", "**/*_test.go", false},
		{"pkg/generated/client.go", "**/generated/**", true},
		{"pkg/generated/client.go", "**/vendor/**", false},
		{"main.go", "*.go", true},
	}
	for _, tc := range cases {
		if got := matchIgnoredPath(tc.file, []string{tc.pattern}); got != tc.want {
			t.Errorf("matchIgnoredPath(%q, %q) = %v, want %v", tc.file, tc.pattern, got, tc.want)
		}
	}
}

func TestRunEvalFile(t *testing.T) {
	corpus := filepath.Join("..", "..", "eval", "ai-sast", "corpus.json")
	response := `{"findings":[{"title":"SQL injection","description":"User input reaches a query","cwe":"CWE-89","severity":"high","confidence":0.9,"path":"main.go","start_line":11,"end_line":12}]}`
	analyzer := NewAnalyzer(&MockProvider{Response: response}, ProviderConfig{Name: "mock", Model: "mock"})
	report, err := RunEvalFile(context.Background(), corpus, analyzer)
	if err != nil {
		t.Fatal(err)
	}
	if report.Expected != 1 || report.TruePositives != 1 || report.FalseNegatives != 0 {
		t.Fatalf("unexpected report: %+v", report)
	}
	if report.Recall != 1 || report.Precision != 1 {
		t.Fatalf("unexpected metrics: %+v", report)
	}
}
