package sca

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAnalyzeBroadenedEcosystems(t *testing.T) {
	root := t.TempDir()
	write := func(rel, body string) {
		t.Helper()
		path := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("pom.xml", `<project>
  <parent><groupId>com.example</groupId><artifactId>parent</artifactId><version>2.0.0</version></parent>
  <properties><log4j.version>2.17.1</log4j.version></properties>
  <dependencies>
    <dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId><version>${log4j.version}</version></dependency>
    <dependency><groupId>junit</groupId><artifactId>junit</artifactId><version>4.13.2</version><scope>test</scope></dependency>
    <dependency><groupId>com.example</groupId><artifactId>managed</artifactId><version>${missing.property}</version></dependency>
  </dependencies>
</project>`)
	write("gradle.lockfile", `# This is a Gradle generated file for dependency locking.
com.google.guava:guava:31.1-jre=compileClasspath,runtimeClasspath
org.slf4j:slf4j-api:2.0.9=runtimeClasspath
empty=`)
	write("Package.resolved", `{"version":2,"pins":[
  {"identity":"swift-nio","kind":"remoteSourceControl","location":"https://github.com/apple/swift-nio.git","state":{"version":"2.65.0","revision":"abc"}},
  {"identity":"unpinned","kind":"remoteSourceControl","location":"https://example.com/unpinned.git","state":{"revision":"def"}}
]}`)
	write("pubspec.lock", `packages:
  http:
    dependency: "direct main"
    description:
      name: http
    source: hosted
    version: "1.2.0"
  test:
    dependency: "direct dev"
    description:
      name: test
    source: hosted
    version: "1.25.0"
  broken:
    dependency: transitive
    version: ""
sdks:
  dart: ">=3.0.0 <4.0.0"
`)
	write("mix.lock", `%{
  "plug": {:hex, :plug, "1.15.3", "checksum", [:mix], [], "hexpm", "hash"},
  "local": {:git, "https://example.com/local.git", "abcdef", [branch: "main"]}
}`)
	write("composer.lock", `{"packages":[{"name":"guzzlehttp/guzzle","version":"v7.4.0","license":["MIT","Apache-2.0"]}]}`)
	write("licenses.json", `{"packages":{
		"pkg:maven/org.apache.logging.log4j/log4j-core@2.17.1":"Apache-2.0",
		"NuGet|Newtonsoft.Json@12.0.1":{"license":"MIT"},
		"Pub|http@1.2.0":"BSD-3-Clause"
	}}`)

	inventory, err := Analyze(root)
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]Package{}
	for _, pkg := range inventory.Packages {
		found[pkg.Ecosystem+"|"+pkg.Name] = pkg
	}
	expected := []struct {
		ecosystem, name, version, scope string
		direct                          bool
	}{
		{"Maven", "org.apache.logging.log4j:log4j-core", "2.17.1", "production", true},
		{"Maven", "junit:junit", "4.13.2", "development", true},
		{"Maven", "com.google.guava:guava", "31.1-jre", "production", false},
		{"Maven", "org.slf4j:slf4j-api", "2.0.9", "production", false},
		{"SwiftURL", "swift-nio", "2.65.0", "production", false},
		{"Pub", "http", "1.2.0", "production", true},
		{"Pub", "test", "1.25.0", "development", true},
		{"Hex", "plug", "1.15.3", "production", false},
		{"Packagist", "guzzlehttp/guzzle", "7.4.0", "production", false},
	}
	for _, want := range expected {
		pkg, ok := found[want.ecosystem+"|"+want.name]
		if !ok {
			t.Errorf("missing package %s/%s: %+v", want.ecosystem, want.name, inventory.Packages)
			continue
		}
		if pkg.Version != want.version || pkg.Scope != want.scope || pkg.Direct != want.direct || pkg.PURL == "" {
			t.Errorf("unexpected package %s/%s: %+v", want.ecosystem, want.name, pkg)
		}
	}
	limitations := ""
	for _, limitation := range inventory.Limitations {
		limitations += "\n" + limitation
	}
	for _, want := range []string{"managed", "unpinned", "broken"} {
		if !containsString(limitations, want) {
			t.Errorf("expected limitation mentioning %q, got:%s", want, limitations)
		}
	}
	if _, ok := found["Maven|com.example:managed"]; ok {
		t.Fatal("unresolved Maven property should not be emitted as pinned package")
	}
	if pkg := found["Packagist|guzzlehttp/guzzle"]; pkg.License != "MIT OR Apache-2.0" {
		t.Fatalf("composer license metadata missing: %+v", pkg)
	}
	if pkg := found["Maven|org.apache.logging.log4j:log4j-core"]; pkg.License != "Apache-2.0" {
		t.Fatalf("PURL licenses.json metadata missing: %+v", pkg)
	}
}

func containsString(haystack, needle string) bool {
	for i := 0; i+len(needle) <= len(haystack); i++ {
		if haystack[i:i+len(needle)] == needle {
			return true
		}
	}
	return false
}
