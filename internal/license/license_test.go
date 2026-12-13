package license

import (
	"testing"

	"github.com/purplepanther/purplepanther/internal/sca"
)

func TestEvaluate(t *testing.T) {
	policy := DefaultPolicy()
	inventory := sca.Inventory{Packages: []sca.Package{
		{Name: "mit", Version: "1.0.0", License: "MIT"},
		{Name: "agpl", Version: "1.0.0", License: "AGPL-3.0-only"},
		{Name: "choice", Version: "1.0.0", License: "MIT OR AGPL-3.0-only"},
		{Name: "stack", Version: "1.0.0", License: "MIT AND AGPL-3.0-only"},
		{Name: "missing", Version: "1.0.0"},
	}}
	findings := Evaluate(inventory, policy)
	if len(findings) != 3 {
		t.Fatalf("expected 3 findings, got %d: %+v", len(findings), findings)
	}
	statuses := map[string]string{}
	for _, finding := range findings {
		statuses[finding.Package.Name] = finding.Status
	}
	if statuses["agpl"] != "denied" || statuses["stack"] != "denied" || statuses["missing"] != "missing" {
		t.Fatalf("unexpected statuses: %+v", statuses)
	}
	if _, found := statuses["choice"]; found {
		t.Fatalf("OR alternative should be allowed: %+v", statuses)
	}
}

func TestAllowList(t *testing.T) {
	policy := Policy{Allow: []string{"MIT", "Apache-2.0"}}
	inventory := sca.Inventory{Packages: []sca.Package{
		{Name: "mit", Version: "1.0.0", License: "MIT"},
		{Name: "gpl", Version: "1.0.0", License: "GPL-3.0-only"},
	}}
	findings := Evaluate(inventory, policy)
	if len(findings) != 1 || findings[0].Package.Name != "gpl" {
		t.Fatalf("unexpected findings: %+v", findings)
	}
}
