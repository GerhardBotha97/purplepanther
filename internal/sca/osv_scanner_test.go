package sca

import (
	"strings"
	"testing"

	"github.com/purplepanther/purplepanther/internal/scanner"
)

const osvScannerTestOutput = `{
  "results": [
    {
      "source": {"path": "/workspace/apps/web/package-lock.json", "type": "lockfile"},
      "packages": [
        {
          "package": {"name": "lodash", "version": "4.17.20", "ecosystem": "npm", "purl": "pkg:npm/lodash@4.17.20"},
          "vulnerabilities": [
            {
              "id": "GHSA-test-lodash",
              "summary": "Prototype pollution",
              "details": "Crafted paths can mutate prototypes.",
              "aliases": ["CVE-2021-23337"],
              "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
              "affected": [{
                "package": {"ecosystem": "npm", "name": "lodash"},
                "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}]
              }]
            }
          ],
          "groups": [{"ids": ["GHSA-test-lodash"], "aliases": ["CVE-2021-23337"], "max_severity": "9.8"}]
        }
      ]
    },
    {
      "source": {"path": "/workspace/pom.xml", "type": "lockfile"},
      "packages": [
        {
          "package": {"name": "org.example:demo", "version": "1.2.3", "ecosystem": "Maven", "purl": "pkg:maven/org.example/demo@1.2.3"},
          "vulnerabilities": [
            {
              "id": "GHSA-test-maven",
              "summary": "Maven issue",
              "database_specific": {"severity": "MODERATE"}
            }
          ],
          "groups": [{"ids": ["GHSA-test-maven"], "max_severity": ""}]
        }
      ]
    }
  ],
  "experimental_config": {"licenses": {"summary": false, "allowlist": []}}
}`

func TestParseOSVScannerJSONNormalization(t *testing.T) {
	parsed, err := ParseOSVScannerJSON([]byte(osvScannerTestOutput), "/workspace")
	if err != nil {
		t.Fatal(err)
	}
	if len(parsed.Findings) != 2 || len(parsed.Packages) != 2 {
		t.Fatalf("unexpected parsed result: %+v", parsed)
	}
	if len(parsed.Files) != 2 || parsed.Files[0] != "apps/web/package-lock.json" || parsed.Files[1] != "pom.xml" {
		t.Fatalf("unexpected files: %+v", parsed.Files)
	}
	lodash := parsed.Findings[0]
	if lodash.ID != "GHSA-test-lodash" || lodash.Severity != "critical" || lodash.FixedVersion != "4.17.21" || lodash.SourceFile != "apps/web/package-lock.json" {
		t.Fatalf("unexpected lodash finding: %+v", lodash)
	}
	maven := parsed.Findings[1]
	if maven.ID != "GHSA-test-maven" || maven.Severity != "medium" || maven.Package.Ecosystem != "Maven" {
		t.Fatalf("unexpected maven finding: %+v", maven)
	}
	finding := lodash.ToFinding()
	if finding.Engine != "osv-scanner" || finding.RuleID != lodash.ID || finding.Evidence["fixed_version"] != "4.17.21" {
		t.Fatalf("unexpected scanner finding: %+v", finding)
	}
}

func TestOSVScannerFindingsRoundTrip(t *testing.T) {
	parsed, err := ParseOSVScannerJSON([]byte(osvScannerTestOutput), "/workspace")
	if err != nil {
		t.Fatal(err)
	}
	findings := []scanner.Finding{}
	for _, finding := range parsed.Findings {
		findings = append(findings, finding.ToFinding())
	}
	roundTrip := OSVScannerFindingsFromScanner(findings)
	if len(roundTrip) != len(parsed.Findings) {
		t.Fatalf("round trip count = %d, want %d", len(roundTrip), len(parsed.Findings))
	}
	if roundTrip[0].ID != "GHSA-test-lodash" || roundTrip[0].Package.PURL != "pkg:npm/lodash@4.17.20" ||
		roundTrip[0].FixedVersion != "4.17.21" || len(roundTrip[0].Aliases) != 1 || roundTrip[0].SourceFile != "apps/web/package-lock.json" {
		t.Fatalf("unexpected round trip finding: %+v", roundTrip[0])
	}
}

func TestOSVScannerStderrLimitations(t *testing.T) {
	limitations := OSVScannerStderrLimitations("WARN No package sources found\nError during extraction: invalid package-lock.json\n", 0)
	if len(limitations) != 2 || !strings.Contains(limitations[0], "no supported package sources") || !strings.Contains(limitations[1], "invalid package-lock.json") {
		t.Fatalf("unexpected limitations: %+v", limitations)
	}
	if len(OSVScannerStderrLimitations("no package sources found", 1)) != 0 {
		t.Fatal("no-package warning should not be a limitation when findings exist")
	}
}
