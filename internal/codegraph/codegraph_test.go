package codegraph

import (
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func writeFixture(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for rel, content := range files {
		full := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func fixtureFiles() map[string]string {
	return map[string]string{
		"go.mod": "module example.com/demo\n\ngo 1.27\n",
		"internal/api/server.go": `package api

import (
	"fmt"
	"example.com/demo/internal/store"
)

type Server struct{}

func NewServer() *Server {
	helper()
	store.Save(fmt.Sprint("ok"))
	return &Server{}
}
`,
		"internal/api/helper.go": `package api

import "example.com/demo/internal/store"

func helper() {
	store.Save("x")
}
`,
		"internal/store/store.go": `package store

import "example.com/demo/internal/api"

func Save(value string) {
	_ = api.NewServer()
}
`,
		"web/src/App.tsx": `import { FunctionalityGraph } from "./graph/FunctionalityGraph";

export default function App() {
  return <FunctionalityGraph />;
}
`,
		"web/src/graph/FunctionalityGraph.tsx": `import { Engine } from "./engine";

export function FunctionalityGraph() {
  const engine = new Engine();
  return engine;
}
`,
		"web/src/graph/engine.ts": `export class Engine {}
export const tick = () => 1;
`,
		"helpers.py": `class Runner:
    def run(self):
        return 1

def thing():
    return Runner()
`,
		"scripts/analyze.py": `import os
from helpers import thing

def main():
    return thing()
`,
		".github/workflows/ci.yml":  "name: ci\non: push\n",
		"web/package.json":          `{"name":"web","dependencies":{"react":"19.0.0"}}`,
		"README.md":                 "# Demo\n",
		"docs/guide.md":             "# Guide\n",
		"node_modules/pkg/index.js": "export function ignored() {}\n",
	}
}

func TestBuildFunctionalityGraph(t *testing.T) {
	root := t.TempDir()
	writeFixture(t, root, fixtureFiles())

	snapshot, err := Build(root, "abc123")
	if err != nil {
		t.Fatalf("Build() error = %v", err)
	}
	if snapshot.SchemaVersion != SchemaVersion {
		t.Fatalf("schema version = %d", snapshot.SchemaVersion)
	}
	if snapshot.Revision != "abc123" {
		t.Fatalf("revision = %q", snapshot.Revision)
	}
	if snapshot.Stats.FilesIndexed < 5 {
		t.Fatalf("files indexed = %d", snapshot.Stats.FilesIndexed)
	}
	if snapshot.Stats.Nodes != len(snapshot.Nodes) || snapshot.Stats.Edges != len(snapshot.Edges) {
		t.Fatalf("stats mismatch: %+v nodes=%d edges=%d", snapshot.Stats, len(snapshot.Nodes), len(snapshot.Edges))
	}

	nodes := map[string]Node{}
	subsystems := map[string]Subsystem{}
	for _, node := range snapshot.Nodes {
		nodes[node.ID] = node
		for _, v := range node.Position {
			if math.IsNaN(v) || math.IsInf(v, 0) {
				t.Fatalf("node %s has non-finite position %v", node.ID, node.Position)
			}
		}
	}
	for _, subsystem := range snapshot.Subsystems {
		subsystems[subsystem.ID] = subsystem
	}
	for _, want := range []string{"internal/api", "internal/store", "web/src/graph", "root"} {
		if _, ok := subsystems[want]; !ok {
			t.Errorf("missing subsystem %q in %v", want, subsystems)
		}
	}
	for id := range nodes {
		if len(id) >= 9 && id[:9] == "module:no" {
			t.Errorf("ignored directory leaked into graph: %s", id)
		}
	}

	// Symbols and containment.
	newServer, ok := nodes["symbol:internal/api/server.go#NewServer"]
	if !ok {
		t.Fatal("missing NewServer symbol")
	}
	if !newServer.Exported || newServer.Kind != NodeSymbol || newServer.StartLine != 10 || newServer.EndLine <= newServer.StartLine {
		t.Fatalf("unexpected NewServer node: %+v", newServer)
	}
	if _, ok := nodes["symbol:web/src/graph/engine.ts#Engine"]; !ok {
		t.Fatal("missing TypeScript class symbol")
	}
	if _, ok := nodes["symbol:helpers.py#Runner"]; !ok {
		t.Fatal("missing Python class symbol")
	}
	if _, ok := nodes["manifest:web/package.json"]; !ok {
		t.Fatal("missing manifest node")
	}
	if _, ok := nodes["doc:README.md"]; !ok {
		t.Fatal("missing doc node")
	}

	// Explained edges: extracted imports, inferred calls, contains.
	foundImport, foundCall, foundTSImport, foundPYImport := false, false, false, false
	for _, edge := range snapshot.Edges {
		switch {
		case edge.Source == "module:internal/api/server.go" && edge.Target == "module:internal/store/store.go" && edge.Relation == EdgeImports:
			foundImport = true
			if edge.Provenance != ProvenanceExtracted || edge.Confidence != 1 || edge.Line != 5 || edge.Reason == "" {
				t.Errorf("unexpected Go import edge: %+v", edge)
			}
		case edge.Source == newServer.ID && edge.Relation == EdgeCalls && edge.Target == "symbol:internal/api/helper.go#helper":
			foundCall = true
			if edge.Provenance != ProvenanceInferred || edge.Confidence <= 0 || edge.Confidence >= 1 || edge.Reason == "" {
				t.Errorf("unexpected call edge: %+v", edge)
			}
		case edge.Source == "module:web/src/App.tsx" && edge.Target == "module:web/src/graph/FunctionalityGraph.tsx" && edge.Relation == EdgeImports:
			foundTSImport = true
			if edge.Provenance != ProvenanceExtracted {
				t.Errorf("unexpected TS import edge: %+v", edge)
			}
		case edge.Source == "module:scripts/analyze.py" && edge.Target == "module:helpers.py" && edge.Relation == EdgeImports:
			foundPYImport = true
		}
	}
	if !foundImport || !foundCall || !foundTSImport || !foundPYImport {
		t.Fatalf("missing edges: goImport=%v call=%v tsImport=%v pyImport=%v", foundImport, foundCall, foundTSImport, foundPYImport)
	}
	if len(snapshot.Insights.Cycles) == 0 {
		t.Fatal("expected import cycle between api and store")
	}
	if len(snapshot.Insights.Hubs) == 0 {
		t.Fatal("expected hub nodes")
	}
	if snapshot.Insights.Hubs[0].Degree == 0 {
		t.Fatalf("hub with zero degree: %+v", snapshot.Insights.Hubs[0])
	}
	for _, node := range snapshot.Nodes {
		if node.Degree == 0 && node.Kind != NodeSubsystem {
			t.Errorf("node %s has zero degree", node.ID)
		}
	}

	// Determinism: a second build produces the same bytes.
	again, err := Build(root, "abc123")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(snapshot, again) {
		t.Fatal("Build() is not deterministic")
	}
	firstJSON, _ := json.Marshal(snapshot)
	secondJSON, _ := json.Marshal(again)
	if string(firstJSON) != string(secondJSON) {
		t.Fatal("snapshot JSON is not deterministic")
	}
}

func TestBuildRespectsBudgets(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{}
	for i := 0; i < 170; i++ {
		dir := filepath.ToSlash(filepath.Join("internal", "pkg"+string(rune('a'+i%26))+string(rune('a'+(i/26)%26))))
		name := filepath.ToSlash(filepath.Join(dir, "file"+string(rune('a'+i%26))+string(rune('a'+(i/26)%26))+".go"))
		files[name] = "package p\n\nfunc A() {}\nfunc B() {}\nfunc C() {}\nfunc D() {}\nfunc E() {}\n"
	}
	writeFixture(t, root, files)

	snapshot, err := Build(root, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(snapshot.Nodes) > maxNodes {
		t.Fatalf("nodes = %d, want <= %d", len(snapshot.Nodes), maxNodes)
	}
	if len(snapshot.Edges) > maxEdges {
		t.Fatalf("edges = %d, want <= %d", len(snapshot.Edges), maxEdges)
	}
	if len(snapshot.Subsystems) > maxSubsystems {
		t.Fatalf("subsystems = %d, want <= %d", len(snapshot.Subsystems), maxSubsystems)
	}
	if !snapshot.Stats.Truncated {
		t.Fatal("expected truncated stats")
	}
	if len(snapshot.Limitations) == 0 {
		t.Fatal("expected limitations for truncated graph")
	}
}

func TestJSImportAliases(t *testing.T) {
	root := t.TempDir()
	writeFixture(t, root, map[string]string{
		"src/api/client.ts":        "export const api = 1;\n",
		"src/components/App.tsx":   "import { api } from \"@/api/client\";\nimport { helper } from \"components/helper\";\nexport function App() { return api + helper(); }\n",
		"src/components/helper.ts": "export function helper() { return 2; }\n",
	})
	snapshot, err := Build(root, "rev")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"module:src/api/client.ts":        "",
		"module:src/components/helper.ts": "",
	}
	for _, edge := range snapshot.Edges {
		if edge.Relation == EdgeImports && edge.Source == "module:src/components/App.tsx" {
			if _, ok := want[edge.Target]; ok {
				delete(want, edge.Target)
			}
		}
	}
	if len(want) != 0 {
		t.Fatalf("missing aliased TS import edges to: %v", want)
	}
}

func TestPythonRelativeImports(t *testing.T) {
	root := t.TempDir()
	writeFixture(t, root, map[string]string{
		"pkg/__init__.py": "",
		"pkg/a.py":        "from .b import helper\n\ndef run():\n    return helper()\n",
		"pkg/b.py":        "def helper():\n    return 1\n",
		"pkg/sub/c.py":    "from ..b import helper\n",
	})
	snapshot, err := Build(root, "rev")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"module:pkg/a.py":     "module:pkg/b.py",
		"module:pkg/sub/c.py": "module:pkg/b.py",
	}
	for _, edge := range snapshot.Edges {
		if edge.Relation == EdgeImports {
			if target, ok := want[edge.Source]; ok && edge.Target == target {
				delete(want, edge.Source)
			}
		}
	}
	if len(want) != 0 {
		t.Fatalf("missing relative Python import edges: %v", want)
	}
}

func TestSubsystemForPath(t *testing.T) {
	cases := map[string]string{
		"internal/api/server.go":               "internal/api",
		"cmd/purplepanther/main.go":            "cmd/purplepanther",
		"web/src/App.tsx":                      "web/src",
		"web/src/graph/GraphScene.tsx":         "web/src/graph",
		"docs/architecture.md":                 "docs",
		"README.md":                            "root",
		"migrations/0001_init.sql":             "migrations",
		"services/billing/handlers/invoice.go": "services/billing",
	}
	for input, want := range cases {
		if got := subsystemForPath(input); got != want {
			t.Errorf("subsystemForPath(%q) = %q, want %q", input, got, want)
		}
	}
}
