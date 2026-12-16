package remediate

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeFixture(t *testing.T, root, rel, content string) {
	t.Helper()
	path := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestApplyDeterministicFixes(t *testing.T) {
	root := t.TempDir()
	writeFixture(t, root, "apps/web/package.json", `{
  "name": "web",
  "dependencies": {
    "lodash": "4.17.20",
    "minimist": "1.2.5",
    "range-pkg": "^4.17.20"
  }
}
`)
	writeFixture(t, root, "apps/web/package-lock.json", `{
  "name": "web",
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "web", "version": "1.0.0"},
    "node_modules/lodash": {"version": "4.17.20", "integrity": "sha512-old", "resolved": "https://example.invalid/lodash.tgz"},
    "node_modules/minimist": {"version": "1.2.5"}
  }
}
`)
	writeFixture(t, root, "services/api/requirements.txt", "requests==2.25.0\n# keep\npytest==8.0.0\n")
	writeFixture(t, root, "services/pay/go.mod", "module pay\n\ngo 1.22\n\nrequire (\n\tgolang.org/x/text v0.3.5 // indirect\n)\n")
	writeFixture(t, root, "services/pay/go.sum", "golang.org/x/text v0.3.5 h1:old\ngolang.org/x/text v0.3.5/go.mod h1:oldmod\ngolang.org/x/text v0.3.6 h1:keep\n")
	writeFixture(t, root, "services/rust/Cargo.lock", "version = 3\n\n[[package]]\nname = \"time\"\nversion = \"0.1.44\"\nchecksum = \"old\"\n\n[[package]]\nname = \"consumer\"\nversion = \"1.0.0\"\ndependencies = [\n \"time 0.1.44\",\n]\n")
	writeFixture(t, root, "secrets/leak.txt", "# synthetic\nTOKEN = \"glpat-synthetic\"\nkeep = true\n")

	findings := []Finding{
		{ID: "sca-lodash", Engine: "sca", Path: "apps/web/package-lock.json", Evidence: map[string]any{
			"fixed_version": "4.17.21", "ecosystem": "npm", "name": "lodash", "version": "4.17.20",
		}},
		{ID: "sca-minimist", Engine: "sca", Path: "apps/web/package-lock.json", Evidence: map[string]any{
			"fixed_version": "1.2.6", "package": "pkg:npm/minimist@1.2.5",
		}},
		{ID: "sca-requests", Engine: "sca", Path: "services/api/requirements.txt", Evidence: map[string]any{
			"fixed_version": "2.25.1", "ecosystem": "PyPI", "name": "requests", "version": "2.25.0",
		}},
		{ID: "sca-text", Engine: "sca", Path: "services/pay/go.mod", Evidence: map[string]any{
			"fixed_version": "v0.3.6", "ecosystem": "Go", "name": "golang.org/x/text", "version": "v0.3.5",
		}},
		{ID: "sca-time", Engine: "sca", Path: "services/rust/Cargo.lock", Evidence: map[string]any{
			"fixed_version": "0.1.45", "ecosystem": "crates.io", "name": "time", "version": "0.1.44",
		}},
		{ID: "secret-1", Engine: "betterleaks", Path: "secrets/leak.txt", StartLine: 2, EndLine: 2},
		{ID: "license-1", Engine: "license", Title: "License policy: denied", Evidence: map[string]any{"license": "AGPL-3.0-only", "status": "denied"}},
		{ID: "ai-1", Engine: "ai_sast", Title: "SQL injection", Evidence: map[string]any{"remediation": "Use a parameterized query."}},
		{ID: "unknown-1", Engine: "other"},
	}

	result, err := Apply(root, findings)
	if err != nil {
		t.Fatal(err)
	}
	if result.FixedCount != 6 {
		t.Fatalf("expected 6 fixed, got %d: %+v", result.FixedCount, result.Items)
	}
	if result.ManualCount != 2 || result.SkippedCount != 1 {
		t.Fatalf("unexpected manual/skipped counts: %+v", result)
	}
	statuses := map[string]string{}
	for _, item := range result.Items {
		statuses[item.FindingID] = item.Status
	}
	if statuses["license-1"] != "manual" || statuses["ai-1"] != "manual" || statuses["unknown-1"] != "skipped" {
		t.Fatalf("unexpected item statuses: %+v", statuses)
	}

	read := func(rel string) string {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	lock := read("apps/web/package-lock.json")
	if !strings.Contains(lock, `"4.17.21"`) || !strings.Contains(lock, `"1.2.6"`) {
		t.Fatalf("npm lock not updated: %s", lock)
	}
	if strings.Contains(lock, "sha512-old") || strings.Contains(lock, "example.invalid") {
		t.Fatalf("stale npm integrity metadata not removed: %s", lock)
	}
	manifest := read("apps/web/package.json")
	if !strings.Contains(manifest, `"lodash": "4.17.21"`) || !strings.Contains(manifest, `"minimist": "1.2.6"`) {
		t.Fatalf("exact npm pins not updated: %s", manifest)
	}
	if !strings.Contains(manifest, `"range-pkg": "^4.17.20"`) {
		t.Fatalf("range pin should remain untouched: %s", manifest)
	}
	if got := read("services/api/requirements.txt"); !strings.Contains(got, "requests==2.25.1") || !strings.Contains(got, "pytest==8.0.0") {
		t.Fatalf("requirements not updated correctly: %s", got)
	}
	if got := read("services/pay/go.mod"); !strings.Contains(got, "golang.org/x/text v0.3.6") {
		t.Fatalf("go.mod not updated: %s", got)
	}
	if got := read("services/pay/go.sum"); strings.Contains(got, "v0.3.5") || !strings.Contains(got, "v0.3.6") {
		t.Fatalf("go.sum not cleaned: %s", got)
	}
	cargo := read("services/rust/Cargo.lock")
	if !strings.Contains(cargo, `name = "time"`+"\n"+`version = "0.1.45"`) || !strings.Contains(cargo, `"time 0.1.45"`) {
		t.Fatalf("Cargo.lock not updated: %s", cargo)
	}
	if strings.Contains(cargo, "checksum") {
		t.Fatalf("stale Cargo checksum not removed: %s", cargo)
	}
	secret := read("secrets/leak.txt")
	if strings.Contains(secret, "glpat-synthetic") || !strings.Contains(secret, "keep = true") {
		t.Fatalf("secret line not removed safely: %q", secret)
	}
	if len(result.ChangedFiles) != 7 {
		t.Fatalf("unexpected changed files: %v", result.ChangedFiles)
	}
}

func TestApplyWithSASTFixer(t *testing.T) {
	root := t.TempDir()
	writeFixture(t, root, "app.py", "def lookup(conn, user_id):\n    return conn.execute(f\"SELECT * FROM users WHERE id = '{user_id}'\").fetchall()\n")
	changedFile := "app.py"
	fixer := func(finding Finding) (bool, string, []string, error) {
		if finding.Engine != "ai_sast" {
			t.Errorf("fixer received unexpected finding: %+v", finding)
		}
		state, err := os.ReadFile(filepath.Join(root, changedFile))
		if err != nil {
			return false, "", nil, err
		}
		updated := strings.Replace(string(state), `f"SELECT * FROM users WHERE id = '{user_id}'"`, `"SELECT * FROM users WHERE id = ?", (user_id,)`, 1)
		updated = strings.Replace(updated, "return conn.execute(\"SELECT * FROM users WHERE id = ?\", (user_id,)).fetchall()", "return conn.execute(\"SELECT * FROM users WHERE id = ?\", (user_id,)).fetchall()", 1)
		if err := os.WriteFile(filepath.Join(root, changedFile), []byte(updated), 0o644); err != nil {
			return false, "", nil, err
		}
		return true, "AI-generated parameterized query applied.", []string{changedFile}, nil
	}
	result, err := ApplyWithSAST(root, []Finding{{
		ID: "ai-1", Engine: "ai_sast", Path: "app.py", StartLine: 2, EndLine: 2,
		Title: "SQL injection", CWE: "CWE-89", Evidence: map[string]any{"remediation": "Use parameters."},
	}}, fixer)
	if err != nil {
		t.Fatal(err)
	}
	if result.FixedCount != 1 || result.ManualCount != 0 || result.Items[0].Status != "fixed" {
		t.Fatalf("unexpected SAST result: %+v", result)
	}
	if len(result.ChangedFiles) != 1 || result.ChangedFiles[0] != "app.py" {
		t.Fatalf("unexpected changed files: %v", result.ChangedFiles)
	}
}

func TestApplyWithSASTFixerFailureRemainsManual(t *testing.T) {
	root := t.TempDir()
	writeFixture(t, root, "app.py", "print('vulnerable')\n")
	fixer := func(Finding) (bool, string, []string, error) {
		return false, "model rejected the patch", nil, nil
	}
	result, err := ApplyWithSAST(root, []Finding{{
		ID: "ai-1", Engine: "ai_sast", Path: "app.py", StartLine: 1, EndLine: 1,
	}}, fixer)
	if err != nil {
		t.Fatal(err)
	}
	if result.FixedCount != 0 || result.ManualCount != 1 || result.Items[0].Status != "manual" {
		t.Fatalf("unexpected fallback result: %+v", result)
	}
	if !strings.Contains(result.Items[0].Detail, "model rejected") {
		t.Fatalf("missing fixer detail: %+v", result.Items[0])
	}
}

func TestApplySecretPathEscapeIsSkipped(t *testing.T) {
	root := t.TempDir()
	outside := filepath.Join(t.TempDir(), "outside.txt")
	if err := os.WriteFile(outside, []byte("TOKEN = \"keep\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := Apply(root, []Finding{{
		ID: "secret", Engine: "betterleaks", Path: "../outside.txt", StartLine: 1, EndLine: 1,
	}})
	if err != nil {
		t.Fatal(err)
	}
	if result.FixedCount != 0 || result.Items[0].Status != "skipped" {
		t.Fatalf("path escape should be skipped: %+v", result)
	}
	data, _ := os.ReadFile(outside)
	if string(data) != "TOKEN = \"keep\"\n" {
		t.Fatalf("outside file was modified: %q", string(data))
	}
}

func TestActionToken(t *testing.T) {
	secret := "test-secret"
	expires := time.Now().Add(time.Hour)
	token, err := SignActionToken(secret, "rem-123", expires)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyActionToken(secret, "rem-123", token, time.Now()); err != nil {
		t.Fatalf("expected valid token: %v", err)
	}
	if err := VerifyActionToken(secret, "other", token, time.Now()); err == nil {
		t.Fatal("token for another remediation must fail")
	}
	if err := VerifyActionToken("wrong", "rem-123", token, time.Now()); err == nil {
		t.Fatal("token with wrong secret must fail")
	}
	if err := VerifyActionToken(secret, "rem-123", token, expires.Add(time.Second)); err == nil {
		t.Fatal("expired token must fail")
	}
	if _, err := SignActionToken("", "rem-123", expires); err == nil {
		t.Fatal("empty signing key must fail")
	}
}

func TestRenderCommentContainsAllFindingsAndFixNow(t *testing.T) {
	data := CommentData{
		RepositoryName:    "acme/repo",
		PullRequestNumber: 4,
		HeadRevision:      "abcdef1234567890",
		Findings: []CommentFinding{
			{Engine: "betterleaks", Title: "GitLab token", Severity: "high", Path: "secrets/a.txt", StartLine: 2},
			{Engine: "sca", Title: "Prototype | pollution", Severity: "critical", Path: "package-lock.json", StartLine: 1},
			{Engine: "license", Title: "License policy: denied", Severity: "high", Path: "apps/package-lock.json", StartLine: 1},
			{Engine: "ai_sast", Title: "SQL injection", Severity: "medium", Path: "app.py", StartLine: 4, EndLine: 5},
		},
		RemediationID:     "rem-1",
		RemediationStatus: "offered",
		ActionURL:         "https://pp.example/api/v1/remediations/rem-1/action?token=abc",
		CopyFixURL:        "https://pp.example/api/v1/remediations/rem-1/copy-fix?token=abc",
		ConsoleURL:        "https://pp.example/#remediations",
		UpdatedAt:         time.Date(2026, 12, 15, 8, 0, 0, 0, time.UTC),
	}
	body := RenderComment(data)
	for _, want := range []string{
		PRCommentMarker,
		"**4 findings**",
		"GitLab token",
		"Prototype \\| pollution",
		"`app.py:4-5`",
		"`secrets/a.txt:2`",
		"[🔧 Fix now →](https://pp.example/api/v1/remediations/rem-1/action?token=abc)",
		"[📋 Copy fix](https://pp.example/api/v1/remediations/rem-1/copy-fix?token=abc)",
		"Open PurplePanther console",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("comment missing %q:\n%s", want, body)
		}
	}
	if strings.Index(body, "critical") > strings.Index(body, "medium") {
		t.Errorf("findings should be ordered by severity:\n%s", body)
	}

	data.RemediationStatus = "partial"
	data.ActionURL = ""
	data.FixPullRequestURL = "https://github.com/acme/repo/pull/9"
	data.FixPullRequestNumber = 9
	data.FixedCount = 3
	data.ManualCount = 1
	updated := RenderComment(data)
	if !strings.Contains(updated, "**Fix proposed:** [#9](https://github.com/acme/repo/pull/9)") {
		t.Fatalf("updated comment missing fix PR link:\n%s", updated)
	}
	if strings.Contains(updated, "Fix now") {
		t.Fatalf("updated comment should not keep Fix now link:\n%s", updated)
	}
}

func TestRenderCommentIncludesVerificationStatus(t *testing.T) {
	body := RenderComment(CommentData{
		RepositoryName:      "acme/repo",
		PullRequestNumber:   9,
		HeadRevision:        "abcdef123456",
		VerificationStatus:  "passed",
		VerificationSummary: "Baseline passed (1/1 commands); candidate passed (1/1 commands).",
		ConsoleURL:          "https://pp.example/#findings",
	})
	if !strings.Contains(body, "### Verification") || !strings.Contains(body, "**Status:** `passed`") || !strings.Contains(body, "candidate passed") {
		t.Fatalf("verification section missing:\n%s", body)
	}
}

func TestRenderCommentLowSeverityHasNoActions(t *testing.T) {
	body := RenderComment(CommentData{
		RepositoryName:    "acme/repo",
		PullRequestNumber: 7,
		HeadRevision:      "abc123",
		Findings: []CommentFinding{
			{Engine: "license", Title: "License policy: missing", Severity: "low", Path: "requirements.txt", StartLine: 1},
			{Engine: "license", Title: "Informational", Severity: "informational", Path: "other.txt", StartLine: 1},
		},
		ConsoleURL: "https://pp.example/#findings",
	})
	if !strings.Contains(body, "License policy: missing") {
		t.Fatalf("low finding missing from comment:\n%s", body)
	}
	if strings.Contains(body, "Fix now") || strings.Contains(body, "Copy fix") {
		t.Fatalf("low-only scan must not include remediation actions:\n%s", body)
	}
	if !strings.Contains(body, "No medium, high, or critical findings") {
		t.Fatalf("low-only scan should explain why no actions are attached:\n%s", body)
	}
}

func TestRenderFixPrompt(t *testing.T) {
	prompt := RenderFixPrompt(FixPromptData{
		Repository:        "acme/repo",
		PullRequestNumber: 4,
		Revision:          "abcdef1234567890",
		Findings: []FixPromptFinding{
			{
				Engine: "sca", Title: "Prototype pollution in lodash", Description: "Crafted paths mutate prototypes.",
				Severity: "high", Path: "apps/package-lock.json", StartLine: 1,
				Evidence: map[string]any{"package": "pkg:npm/lodash@4.17.20", "fixed_version": "4.17.21"},
			},
			{
				Engine: "ai_sast", Title: "SQL injection", Description: "user_id is interpolated into SQL.",
				Severity: "critical", CWE: "CWE-89", Path: "app.py", StartLine: 5, EndLine: 5,
				Evidence: map[string]any{"remediation": "Use a parameterized query."},
			},
		},
	})
	for _, want := range []string{
		"acme/repo", "pull request #4", "abcdef123456",
		"Findings (2):", "[critical] SQL injection", "CWE-89",
		"Location: app.py:5", "Suggested fix: Use a parameterized query.",
		"Fixed version: 4.17.21", "Package: pkg:npm/lodash@4.17.20",
		"run the relevant tests",
	} {
		if !strings.Contains(prompt, want) {
			t.Errorf("prompt missing %q:\n%s", want, prompt)
		}
	}
	if strings.Index(prompt, "SQL injection") > strings.Index(prompt, "Prototype pollution") {
		t.Fatalf("prompt findings should be sorted by severity:\n%s", prompt)
	}
}
