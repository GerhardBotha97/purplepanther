package sca

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAnalyzeAndMatch(t *testing.T) {
	root := t.TempDir()
	write := func(name, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(root, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("package-lock.json", `{
		"packages": {
			"": {"name": "demo"},
			"node_modules/lodash": {"version": "4.17.20", "dev": false},
			"node_modules/minimist": {"version": "1.2.5", "dev": false},
			"node_modules/demo-agpl": {"version": "1.0.0", "license": "AGPL-3.0-only"}
		}
	}`)
	write("requirements.txt", "requests==2.25.0\nflask>=3\n")
	write("go.mod", "module demo\n\nrequire (\n\tgolang.org/x/text v0.3.5 // indirect\n)\n")
	write("Cargo.lock", "[[package]]\nname = \"time\"\nversion = \"0.1.44\"\n")
	write("licenses.json", `{"packages":{"lodash@4.17.20":"MIT","minimist@1.2.5":"MIT","requests@2.25.0":"Apache-2.0"}}`)

	inventory, err := Analyze(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(inventory.Packages) != 6 {
		t.Fatalf("expected 6 packages, got %d: %+v", len(inventory.Packages), inventory.Packages)
	}
	if len(inventory.Limitations) != 1 {
		t.Fatalf("expected one unpinned limitation, got %+v", inventory.Limitations)
	}

	advisories, err := LoadAdvisories()
	if err != nil {
		t.Fatal(err)
	}
	matches := Match(inventory, advisories)
	if len(matches) != 5 {
		t.Fatalf("expected 5 matches, got %d: %+v", len(matches), matches)
	}

	for _, pkg := range inventory.Packages {
		switch pkg.Name {
		case "lodash":
			if pkg.License != "MIT" || !pkg.Direct {
				t.Fatalf("unexpected lodash package: %+v", pkg)
			}
		case "requests":
			if pkg.License != "Apache-2.0" {
				t.Fatalf("unexpected requests license: %+v", pkg)
			}
		}
	}
}
