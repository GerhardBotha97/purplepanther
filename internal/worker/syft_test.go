package worker

import (
	"testing"

	"github.com/purplepanther/purplepanther/internal/sca"
)

func TestMergeSyftPackages(t *testing.T) {
	inventory := sca.Inventory{Packages: []sca.Package{
		{Ecosystem: "PyPI", Name: "requests", Version: "2.31.0", Scope: "runtime", SourceFile: "requirements.txt"},
	}}
	merged := mergeSyftPackages(inventory, []sca.Package{
		{Ecosystem: "PyPI", Name: "requests", Version: "2.31.0", License: "Apache-2.0", PURL: "pkg:pypi/requests@2.31.0", SourceFile: "syft"},
		{Ecosystem: "npm", Name: "lodash", Version: "4.17.20", License: "MIT", SourceFile: "syft"},
		{Ecosystem: "npm", Name: "lodash", Version: "4.17.20", License: "MIT", SourceFile: "syft"},
	})
	if len(merged.Packages) != 2 {
		t.Fatalf("packages = %d, want 2", len(merged.Packages))
	}
	if merged.Packages[0].License != "Apache-2.0" || merged.Packages[0].SourceFile != "requirements.txt" {
		t.Fatalf("existing package not enriched in place: %+v", merged.Packages[0])
	}
	if merged.Packages[1].Name != "lodash" {
		t.Fatalf("unexpected appended package: %+v", merged.Packages[1])
	}
}
