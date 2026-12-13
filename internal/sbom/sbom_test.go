package sbom

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/purplepanther/purplepanther/internal/sca"
)

func fixture() sca.Inventory {
	return sca.Inventory{Revision: "abc", Packages: []sca.Package{
		{Ecosystem: "npm", Name: "lodash", Version: "4.17.20", PURL: "pkg:npm/lodash@4.17.20", License: "MIT"},
		{Ecosystem: "npm", Name: "demo-agpl", Version: "1.0.0", PURL: "pkg:npm/demo-agpl@1.0.0", License: "AGPL-3.0-only"},
	}}
}

func TestCycloneDX(t *testing.T) {
	data, err := CycloneDX(fixture(), "abc")
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if err := json.Unmarshal(data, &document); err != nil {
		t.Fatal(err)
	}
	if document["bomFormat"] != "CycloneDX" || document["specVersion"] != "1.6" {
		t.Fatalf("unexpected document: %+v", document)
	}
	if !strings.Contains(string(data), "pkg:npm/lodash@4.17.20") {
		t.Fatal("expected lodash purl")
	}
	again, _ := CycloneDX(fixture(), "abc")
	if string(data) != string(again) {
		t.Fatal("expected deterministic CycloneDX output for the same revision")
	}
}

func TestSPDX(t *testing.T) {
	data, err := SPDX(fixture(), "abc")
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if err := json.Unmarshal(data, &document); err != nil {
		t.Fatal(err)
	}
	if document["spdxVersion"] != "SPDX-2.3" {
		t.Fatalf("unexpected document: %+v", document)
	}
	if !strings.Contains(string(data), "AGPL-3.0-only") {
		t.Fatal("expected license expression")
	}
}
