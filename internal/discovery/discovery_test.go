package discovery

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func writeFile(t *testing.T, root, rel, content string) {
	t.Helper()
	path := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestAnalyzePolyglotMonorepo(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "pnpm-workspace.yaml", "packages:\n  - apps/*\n")
	writeFile(t, root, "apps/frontend/package.json", `{"dependencies":{"next":"15.0.0","react":"19.0.0"},"devDependencies":{"vitest":"2.0.0"}}`)
	writeFile(t, root, "apps/frontend/pnpm-lock.yaml", "lockfileVersion: '9.0'\n")
	writeFile(t, root, "apps/frontend/app/page.tsx", "export default function Page() { return null }\n")
	writeFile(t, root, "services/payments/go.mod", "module example.com/payments\n\nrequire github.com/gin-gonic/gin v1.10.0\n")
	writeFile(t, root, "services/payments/main.go", "package main\n")
	writeFile(t, root, "services/analytics/pyproject.toml", "[project]\nname='analytics'\ndependencies=['fastapi','pytest']\n")
	writeFile(t, root, "services/analytics/uv.lock", "version = 1\n")
	writeFile(t, root, "services/analytics/app.py", "import fastapi\n")
	writeFile(t, root, "services/identity/build.gradle", "plugins { id 'org.springframework.boot' version '3.3.0' }\ndependencies { testImplementation 'org.junit.jupiter:junit-jupiter:5.10.0' }\n")
	writeFile(t, root, "libs/crypto/Cargo.toml", "[package]\nname='crypto'\n[dependencies]\naxum='0.7'\ntokio='1'\n")
	writeFile(t, root, "libs/crypto/Cargo.lock", "[[package]]\nname='axum'\nversion='0.7.0'\n")
	writeFile(t, root, "libs/crypto/src/lib.rs", "pub fn f() {}\n")
	writeFile(t, root, "infra/main.tf", "terraform {}\n")
	writeFile(t, root, ".github/workflows/ci.yml", "name: ci\n")

	profile, err := Analyze(root)
	if err != nil {
		t.Fatal(err)
	}
	assertContainsAll(t, "languages", profile.Languages, "JavaScript / TypeScript", "Go", "Python", "Java / Kotlin", "Rust")
	assertContainsAll(t, "package managers", profile.PackageManagers, "pnpm", "gomod", "uv", "gradle", "cargo", "terraform", "github-actions")
	if slices.Contains(profile.PackageManagers, "npm") {
		t.Fatalf("pnpm project should not emit npm: %v", profile.PackageManagers)
	}
	assertContainsAll(t, "frameworks", profile.Frameworks, "nextjs", "react", "gin", "fastapi", "spring-boot", "axum", "tokio")
	assertContainsAll(t, "build systems", profile.BuildSystems, "node", "go", "python", "jvm", "rust")
	assertContainsAll(t, "test frameworks", profile.TestFrameworks, "vitest", "pytest", "junit")
	if !slices.Contains(profile.Workspaces, "pnpm-workspace.yaml") {
		t.Fatalf("missing pnpm workspace: %v", profile.Workspaces)
	}
	paths := make([]string, 0, len(profile.Manifests))
	for _, manifest := range profile.Manifests {
		paths = append(paths, manifest.Path)
	}
	assertContainsAll(t, "manifests", paths,
		"apps/frontend/package.json",
		"services/payments/go.mod",
		"services/analytics/uv.lock",
		"libs/crypto/Cargo.lock",
		"infra/main.tf",
		".github/workflows/ci.yml",
	)
}

func assertContainsAll(t *testing.T, label string, got []string, want ...string) {
	t.Helper()
	for _, value := range want {
		if !slices.Contains(got, value) {
			t.Errorf("%s missing %q: %v", label, value, got)
		}
	}
}
