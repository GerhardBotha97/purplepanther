package sca

import "testing"

func TestParseSyftJSON(t *testing.T) {
	data := []byte(`{"artifacts":[
		{"id":"1","name":"lodash","version":"4.17.20","type":"npm","purl":"pkg:npm/lodash@4.17.20","licenses":[{"value":"MIT"}]},
		{"id":"2","name":"requests","version":"2.31.0","type":"python","purl":"pkg:pypi/requests@2.31.0","licenses":[{"value":"Apache-2.0"}]},
		{"id":"1","name":"lodash","version":"4.17.20","type":"npm","purl":"pkg:npm/lodash@4.17.20"}
	]}`)
	packages, err := ParseSyftJSON(data, "syft.json")
	if err != nil {
		t.Fatal(err)
	}
	if len(packages) != 2 {
		t.Fatalf("expected 2 deduplicated packages, got %d", len(packages))
	}
	if packages[0].Ecosystem != "npm" || packages[0].Name != "lodash" || packages[0].License != "MIT" {
		t.Fatalf("unexpected npm package: %+v", packages[0])
	}
	if packages[1].Ecosystem != "PyPI" || packages[1].SourceFile != "syft.json" {
		t.Fatalf("unexpected python package: %+v", packages[1])
	}
}

func TestParseSyftJSONRejectsInvalid(t *testing.T) {
	if _, err := ParseSyftJSON([]byte(`{"foo":1}`), "syft.json"); err == nil {
		t.Fatal("expected missing artifacts error")
	}
}
