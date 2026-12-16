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

func TestEvaluateNormalizesCommonExpressions(t *testing.T) {
	policy := Policy{Allow: []string{"MIT", "Apache-2.0", "BSD-3-Clause"}, Deny: []string{"AGPL-3.0-only"}}
	inventory := sca.Inventory{Packages: []sca.Package{
		{Name: "expat", Version: "1.0.0", License: "Expat"},
		{Name: "apache", Version: "1.0.0", License: "Apache License, Version 2.0"},
		{Name: "bsd", Version: "1.0.0", License: "New BSD"},
		{Name: "with-exception", Version: "1.0.0", License: "Apache-2.0 WITH LLVM-exception"},
		{Name: "agpl-exception", Version: "1.0.0", License: "AGPL-3.0-only WITH Classpath-exception-2.0"},
		{Name: "or-choice", Version: "1.0.0", License: "GPL-3.0-only OR MIT"},
		{Name: "and-stack", Version: "1.0.0", License: "MIT AND AGPL-3.0-only"},
		{Name: "see-file", Version: "1.0.0", License: "SEE LICENSE IN LICENSE.txt"},
	}}
	findings := Evaluate(inventory, policy)
	statuses := map[string]string{}
	for _, finding := range findings {
		statuses[finding.Package.Name] = finding.Status
	}
	for _, allowed := range []string{"expat", "apache", "bsd", "with-exception", "or-choice"} {
		if status, found := statuses[allowed]; found {
			t.Errorf("%s should satisfy allow list, got status %q", allowed, status)
		}
	}
	for _, denied := range []string{"agpl-exception", "and-stack"} {
		if statuses[denied] != "denied" {
			t.Errorf("%s should be denied, got %q", denied, statuses[denied])
		}
	}
	if statuses["see-file"] != "missing" {
		t.Errorf("SEE LICENSE reference should be missing/unusable, got %q", statuses["see-file"])
	}
}
