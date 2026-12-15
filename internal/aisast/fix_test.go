package aisast

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGenerateAndApplyFixPlan(t *testing.T) {
	root := t.TempDir()
	file := "app.py"
	content := "import sqlite3\n\n\ndef lookup(conn, user_id):\n    query = f\"SELECT * FROM users WHERE id = '{user_id}'\"\n    return conn.execute(query).fetchall()\n"
	if err := os.WriteFile(filepath.Join(root, file), []byte(content), 0o640); err != nil {
		t.Fatal(err)
	}
	response := `{
		"summary": "Use a parameterized query and insert a validation helper import.",
		"edits": [
			{
				"path": "app.py",
				"start_line": 1,
				"end_line": 1,
				"replacement": "import sqlite3\nfrom urllib.parse import unquote"
			},
			{
				"path": "app.py",
				"start_line": 5,
				"end_line": 5,
				"replacement": "    query = \"SELECT * FROM users WHERE id = ?\"\n    return conn.execute(query, (user_id,)).fetchall()"
			}
		]
	}`
	analyzer := NewAnalyzer(&MockProvider{Response: response}, ProviderConfig{Name: "mock", Model: "mock"})
	plan, inputTokens, outputTokens, err := analyzer.GenerateFix(context.Background(), root, Finding{
		Title:       "SQL injection",
		Description: "user_id is interpolated into SQL",
		CWE:         "CWE-89",
		Severity:    "high",
		Path:        file,
		StartLine:   5,
		EndLine:     5,
		Remediation: "Use a parameterized query.",
	})
	if err != nil {
		t.Fatal(err)
	}
	if inputTokens != 0 || outputTokens != 0 {
		t.Fatalf("unexpected mock token counts: %d/%d", inputTokens, outputTokens)
	}
	if len(plan.Edits) != 2 || plan.Summary == "" {
		t.Fatalf("unexpected plan: %+v", plan)
	}
	changed, err := ApplyFixPlan(root, plan)
	if err != nil {
		t.Fatal(err)
	}
	if changed != file {
		t.Fatalf("unexpected changed path: %q", changed)
	}
	data, err := os.ReadFile(filepath.Join(root, file))
	if err != nil {
		t.Fatal(err)
	}
	updated := string(data)
	if !strings.Contains(updated, "from urllib.parse import unquote") || !strings.Contains(updated, "conn.execute(query, (user_id,)).fetchall()") {
		t.Fatalf("fix was not applied:\n%s", updated)
	}
	if strings.Contains(updated, "SELECT * FROM users WHERE id = '{user_id}'") {
		t.Fatalf("vulnerable query remains:\n%s", updated)
	}
	info, err := os.Stat(filepath.Join(root, file))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o640 {
		t.Fatalf("file mode changed: %o", info.Mode().Perm())
	}
}

func TestFixPlanRejectsOtherFileAndInvalidRange(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "app.py"), []byte("line one\nline two\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	repo, err := OpenRepo(root)
	if err != nil {
		t.Fatal(err)
	}
	cases := []FixPlan{
		{Summary: "other file", Edits: []FixEdit{{Path: "other.py", StartLine: 1, EndLine: 1, Replacement: "x"}}},
		{Summary: "bad range", Edits: []FixEdit{{Path: "app.py", StartLine: 9, EndLine: 10, Replacement: "x"}}},
		{Summary: "secret", Edits: []FixEdit{{Path: "app.py", StartLine: 1, EndLine: 1, Replacement: "token = \"ghp_abcdefghijklmnopqrstuvwxyz0123456789\""}}},
		{Summary: "no change", Edits: []FixEdit{{Path: "app.py", StartLine: 1, EndLine: 1, Replacement: "line one"}}},
		{Summary: "overlap", Edits: []FixEdit{
			{Path: "app.py", StartLine: 1, EndLine: 2, Replacement: "a"},
			{Path: "app.py", StartLine: 2, EndLine: 2, Replacement: "b"},
		}},
	}
	for _, plan := range cases {
		if err := ValidateFixPlan(repo, "app.py", plan); err == nil {
			t.Errorf("expected plan to be rejected: %+v", plan)
		}
	}
}

func TestFixPlanRejectsForkedResponseAndNoJSON(t *testing.T) {
	if _, err := ParseFixPlan("not json"); err == nil {
		t.Fatal("expected parse failure")
	}
	plan, err := ParseFixPlan("```json\n{\"summary\":\"x\",\"edits\":[]}\n```")
	if err != nil {
		t.Fatal(err)
	}
	if plan.Summary != "x" || len(plan.Edits) != 0 {
		t.Fatalf("unexpected plan: %+v", plan)
	}
}

func TestApplyFixPlanPreservesCRLF(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "app.go"), []byte("package main\r\n\r\nfunc main() {}\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	plan := FixPlan{Summary: "insert validation", Edits: []FixEdit{{
		Path: "app.go", StartLine: 3, EndLine: 2, Replacement: "// validated\n",
	}}}
	changed, err := ApplyFixPlan(root, plan)
	if err != nil {
		t.Fatal(err)
	}
	if changed != "app.go" {
		t.Fatalf("unexpected changed path: %q", changed)
	}
	data, _ := os.ReadFile(filepath.Join(root, "app.go"))
	if !strings.Contains(string(data), "package main\r\n\r\n// validated\r\nfunc main() {}\r\n") {
		t.Fatalf("CRLF insertion failed: %q", string(data))
	}
}
