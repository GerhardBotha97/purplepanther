package remediate

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeEcosystemFixture(t *testing.T, root, rel, content string) {
	t.Helper()
	path := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func readEcosystemFixture(t *testing.T, root, rel string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestApplyDeterministicNewerEcosystemFixes(t *testing.T) {
	root := t.TempDir()
	writeEcosystemFixture(t, root, "service/pom.xml", `<project>
  <properties>
    <log4j.version>2.17.1</log4j.version>
  </properties>
  <dependencies>
    <dependency>
      <groupId>org.apache.logging.log4j</groupId>
      <artifactId>log4j-core</artifactId>
      <version>${log4j.version}</version>
    </dependency>
    <dependency>
      <groupId>com.google.guava</groupId>
      <artifactId>guava</artifactId>
      <version>31.1-jre</version>
    </dependency>
  </dependencies>
</project>`)
	writeEcosystemFixture(t, root, "service/gradle.lockfile", "com.google.guava:guava:31.1-jre=runtimeClasspath\n")
	writeEcosystemFixture(t, root, "dotnet/packages.lock.json", `{
  "version": 1,
  "dependencies": {
    "net8.0": {
      "Newtonsoft.Json": {"type": "Direct", "resolved": "12.0.1", "contentHash": "sha512-old"},
      "Other": {"type": "Transitive", "resolved": "1.0.0", "contentHash": "keep"}
    }
  }
}`)
	writeEcosystemFixture(t, root, "ruby/Gemfile.lock", `GEM
  remote: https://rubygems.org/
  specs:
    rack (2.2.6)
    rails (7.1.0)
      rack (>= 2.2)

CHECKSUMS
  rack (2.2.6) sha256=oldchecksum
  rails (7.1.0) sha256=keepchecksum

DEPENDENCIES
  rack (~> 2.2)
`)
	writeEcosystemFixture(t, root, "php/composer.lock", `{
  "packages": [
    {"name": "guzzlehttp/guzzle", "version": "v7.4.0", "license": ["MIT"], "dist": {"url": "old"}, "source": {"reference": "old"}},
    {"name": "other/pkg", "version": "1.0.0", "license": ["Apache-2.0"]}
  ]
}`)
	writeEcosystemFixture(t, root, "swift/Package.resolved", `{
  "version": 2,
  "pins": [
    {"identity": "swift-nio", "location": "https://github.com/apple/swift-nio.git", "state": {"version": "2.65.0", "revision": "oldrevision"}},
    {"identity": "other", "location": "https://example.com/other.git", "state": {"version": "1.0.0", "revision": "keep"}}
  ]
}`)
	writeEcosystemFixture(t, root, "dart/pubspec.lock", `packages:
  http:
    dependency: "direct main"
    description:
      name: http
      sha256: oldsha
      url: "https://pub.dev"
    source: hosted
    version: "1.2.0"
  test:
    dependency: "direct dev"
    description:
      name: test
      sha256: keepsha
    source: hosted
    version: "1.25.0"
sdks:
  dart: ">=3.0.0 <4.0.0"
`)
	writeEcosystemFixture(t, root, "elixir/mix.lock", `%{
  "plug": {:hex, :plug, "1.15.3", "oldchecksum", [:mix], [], "hexpm", "oldhash"},
  "other": {:hex, :other, "1.0.0", "keepchecksum", [:mix], [], "hexpm", "keephash"}
}`)

	findings := []Finding{
		{ID: "maven-log4j", Engine: "sca", Path: "service/pom.xml", Evidence: map[string]any{
			"fixed_version": "2.17.2", "ecosystem": "Maven", "name": "org.apache.logging.log4j:log4j-core", "version": "2.17.1",
		}},
		{ID: "maven-guava", Engine: "sca", Path: "service/pom.xml", Evidence: map[string]any{
			"fixed_version": "32.0.0-jre", "ecosystem": "Maven", "name": "com.google.guava:guava", "version": "31.1-jre",
		}},
		{ID: "gradle-guava", Engine: "sca", Path: "service/gradle.lockfile", Evidence: map[string]any{
			"fixed_version": "32.0.0-jre", "ecosystem": "Maven", "name": "com.google.guava:guava", "version": "31.1-jre",
		}},
		{ID: "nuget", Engine: "sca", Path: "dotnet/packages.lock.json", Evidence: map[string]any{
			"fixed_version": "13.0.1", "ecosystem": "NuGet", "name": "Newtonsoft.Json", "version": "12.0.1",
		}},
		{ID: "gem", Engine: "sca", Path: "ruby/Gemfile.lock", Evidence: map[string]any{
			"fixed_version": "2.2.8", "ecosystem": "RubyGems", "name": "rack", "version": "2.2.6",
		}},
		{ID: "composer", Engine: "sca", Path: "php/composer.lock", Evidence: map[string]any{
			"fixed_version": "7.8.1", "ecosystem": "Packagist", "name": "guzzlehttp/guzzle", "version": "7.4.0",
		}},
		{ID: "swift", Engine: "sca", Path: "swift/Package.resolved", Evidence: map[string]any{
			"fixed_version": "2.66.0", "ecosystem": "SwiftURL", "name": "swift-nio", "version": "2.65.0",
		}},
		{ID: "pub", Engine: "sca", Path: "dart/pubspec.lock", Evidence: map[string]any{
			"fixed_version": "1.2.1", "ecosystem": "Pub", "name": "http", "version": "1.2.0",
		}},
		{ID: "hex", Engine: "sca", Path: "elixir/mix.lock", Evidence: map[string]any{
			"fixed_version": "1.15.4", "ecosystem": "Hex", "name": "plug", "version": "1.15.3",
		}},
	}

	result, err := Apply(root, findings)
	if err != nil {
		t.Fatal(err)
	}
	if result.FixedCount != len(findings) {
		t.Fatalf("expected %d fixed, got %d: %+v", len(findings), result.FixedCount, result.Items)
	}
	for _, item := range result.Items {
		if item.Status != "fixed" {
			t.Errorf("finding %s not fixed: %+v", item.FindingID, item)
		}
	}

	pom := readEcosystemFixture(t, root, "service/pom.xml")
	if !strings.Contains(pom, "<log4j.version>2.17.2</log4j.version>") || !strings.Contains(pom, "<version>32.0.0-jre</version>") {
		t.Fatalf("pom.xml not updated:\n%s", pom)
	}
	gradle := readEcosystemFixture(t, root, "service/gradle.lockfile")
	if gradle != "com.google.guava:guava:32.0.0-jre=runtimeClasspath\n" {
		t.Fatalf("gradle.lockfile not updated:\n%s", gradle)
	}
	nuget := readEcosystemFixture(t, root, "dotnet/packages.lock.json")
	if !strings.Contains(nuget, `"resolved": "13.0.1"`) || strings.Contains(nuget, "sha512-old") || !strings.Contains(nuget, `"contentHash": "keep"`) {
		t.Fatalf("packages.lock.json not updated:\n%s", nuget)
	}
	gem := readEcosystemFixture(t, root, "ruby/Gemfile.lock")
	if !strings.Contains(gem, "rack (2.2.8)") || strings.Contains(gem, "oldchecksum") || !strings.Contains(gem, "keepchecksum") || !strings.Contains(gem, "rack (~> 2.2)") {
		t.Fatalf("Gemfile.lock not updated:\n%s", gem)
	}
	composer := readEcosystemFixture(t, root, "php/composer.lock")
	if !strings.Contains(composer, `"version": "v7.8.1"`) || strings.Contains(composer, `"dist"`) || strings.Contains(composer, `"source"`) || !strings.Contains(composer, `"other/pkg"`) {
		t.Fatalf("composer.lock not updated:\n%s", composer)
	}
	swift := readEcosystemFixture(t, root, "swift/Package.resolved")
	if !strings.Contains(swift, `"version": "2.66.0"`) || strings.Contains(swift, "oldrevision") || !strings.Contains(swift, "keep") {
		t.Fatalf("Package.resolved not updated:\n%s", swift)
	}
	pub := readEcosystemFixture(t, root, "dart/pubspec.lock")
	if !strings.Contains(pub, `version: "1.2.1"`) || strings.Contains(pub, "oldsha") || !strings.Contains(pub, "keepsha") || !strings.Contains(pub, "keep") {
		t.Fatalf("pubspec.lock not updated:\n%s", pub)
	}
	mix := readEcosystemFixture(t, root, "elixir/mix.lock")
	if !strings.Contains(mix, `"1.15.4"`) || strings.Contains(mix, "oldchecksum") || strings.Contains(mix, "oldhash") || !strings.Contains(mix, "keepchecksum") {
		t.Fatalf("mix.lock not updated:\n%s", mix)
	}
}

func TestApplyNewerEcosystemUnsupportedOrAlreadyFixed(t *testing.T) {
	root := t.TempDir()
	writeEcosystemFixture(t, root, "ruby/Gemfile.lock", "GEM\n  specs:\n    rack (2.2.8)\n")
	result, err := Apply(root, []Finding{
		{ID: "already", Engine: "sca", Path: "ruby/Gemfile.lock", Evidence: map[string]any{
			"fixed_version": "2.2.8", "ecosystem": "RubyGems", "name": "rack", "version": "2.2.8",
		}},
		{ID: "unknown", Engine: "sca", Path: "other.txt", Evidence: map[string]any{
			"fixed_version": "1.0.1", "ecosystem": "CocoaPods", "name": "x", "version": "1.0.0",
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.FixedCount != 0 || result.ManualCount != 2 {
		t.Fatalf("unexpected result: %+v", result)
	}
}
