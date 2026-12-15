package codegraph

import (
	"fmt"
	"io/fs"
	"math"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

const (
	maxSources        = 140
	maxSymbolsPerFile = 4
	maxTotalSymbols   = 420
	maxManifests      = 30
	maxDocs           = 10
	maxSubsystems     = 16
	maxEdges          = 2500
	maxCallEdges      = 300
	maxNodes          = 800
	maxWalkEntries    = 20000
	maxParseBytes     = 512 * 1024
	maxHubCount       = 8
	maxCycleCount     = 5
	maxCycleLength    = 12
)

var skipGraphDirs = map[string]bool{
	".git": true, ".hg": true, ".svn": true, "node_modules": true,
	"vendor": true, "target": true, "build": true, "dist": true,
	".next": true, ".nuxt": true, ".venv": true, "venv": true,
	"__pycache__": true, ".pytest_cache": true, ".mypy_cache": true,
	".terraform": true, ".gradle": true, "Pods": true, ".dart_tool": true,
	"bin": true, "obj": true, "coverage": true, ".turbo": true,
	".cache": true, "out": true, ".purplepanther": true,
}

type candidate struct {
	rel      string
	language string
	kind     string // module, manifest, doc
	size     int64
	isTest   bool
}

type graphBuilder struct {
	nodes         []Node
	edges         []Edge
	edgeKeys      map[string]bool
	nodeIndex     map[string]int
	callEdges     int
	edgesTrunc    bool
	symbolsOmited int
}

func (b *graphBuilder) addEdge(edge Edge) bool {
	if b.edgeKeys == nil {
		b.edgeKeys = map[string]bool{}
	}
	key := edge.Source + "\x00" + edge.Target + "\x00" + edge.Relation
	if b.edgeKeys[key] {
		return false
	}
	if len(b.edges) >= maxEdges {
		b.edgesTrunc = true
		return false
	}
	b.edgeKeys[key] = true
	b.edges = append(b.edges, edge)
	return true
}

// Build produces a deterministic functionality graph snapshot for root.
func Build(root, revision string) (Snapshot, error) {
	info, err := os.Stat(root)
	if err != nil {
		return Snapshot{}, fmt.Errorf("stat graph root: %w", err)
	}
	if !info.IsDir() {
		return Snapshot{}, fmt.Errorf("graph root is not a directory")
	}

	var sources, manifests, docs []candidate
	filesScanned := 0
	skippedLarge := 0
	walkTruncated := false
	walkErr := filepath.WalkDir(root, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		rel, relErr := filepath.Rel(root, p)
		if relErr != nil {
			return nil
		}
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if rel == "." {
				return nil
			}
			name := d.Name()
			if skipGraphDirs[name] {
				return fs.SkipDir
			}
			if strings.HasPrefix(name, ".") && name != ".github" {
				return fs.SkipDir
			}
			return nil
		}
		filesScanned++
		if filesScanned > maxWalkEntries {
			walkTruncated = true
			return fs.SkipAll
		}
		entryInfo, infoErr := d.Info()
		if infoErr != nil || !entryInfo.Mode().IsRegular() {
			return nil
		}
		if lang := languageForPath(rel); lang != "" {
			if entryInfo.Size() > maxParseBytes || entryInfo.Size() == 0 {
				skippedLarge++
				return nil
			}
			sources = append(sources, candidate{
				rel:      rel,
				language: lang,
				kind:     NodeModule,
				size:     entryInfo.Size(),
				isTest:   isTestPath(rel),
			})
			return nil
		}
		if kind := manifestKind(rel); kind != "" {
			if entryInfo.Size() > maxParseBytes {
				skippedLarge++
				return nil
			}
			manifests = append(manifests, candidate{rel: rel, kind: NodeManifest, size: entryInfo.Size()})
			return nil
		}
		if isDocPath(rel) {
			if entryInfo.Size() > maxParseBytes {
				skippedLarge++
				return nil
			}
			docs = append(docs, candidate{rel: rel, kind: NodeDoc, size: entryInfo.Size()})
		}
		return nil
	})
	if walkErr != nil {
		return Snapshot{}, fmt.Errorf("walk graph root: %w", walkErr)
	}

	sourceCandidates := len(sources)
	sort.SliceStable(sources, func(i, j int) bool {
		left := float64(sources[i].size)
		if sources[i].isTest {
			left *= 0.3
		}
		right := float64(sources[j].size)
		if sources[j].isTest {
			right *= 0.3
		}
		if left != right {
			return left > right
		}
		return sources[i].rel < sources[j].rel
	})
	if len(sources) > maxSources {
		sources = sources[:maxSources]
	}
	sort.SliceStable(manifests, func(i, j int) bool { return manifests[i].rel < manifests[j].rel })
	manifestCandidates := len(manifests)
	if len(manifests) > maxManifests {
		manifests = manifests[:maxManifests]
	}
	sort.SliceStable(docs, func(i, j int) bool {
		if docs[i].rel == "README.md" {
			return true
		}
		if docs[j].rel == "README.md" {
			return false
		}
		return docs[i].rel < docs[j].rel
	})
	docCandidates := len(docs)
	if len(docs) > maxDocs {
		docs = docs[:maxDocs]
	}

	allEntries := make([]candidate, 0, len(sources)+len(manifests)+len(docs))
	allEntries = append(allEntries, sources...)
	allEntries = append(allEntries, manifests...)
	allEntries = append(allEntries, docs...)

	rawCounts := map[string]int{}
	for _, entry := range allEntries {
		rawCounts[subsystemForPath(entry.rel)]++
	}
	rawSubsystems := make([]string, 0, len(rawCounts))
	for id := range rawCounts {
		rawSubsystems = append(rawSubsystems, id)
	}
	sort.Slice(rawSubsystems, func(i, j int) bool {
		if rawCounts[rawSubsystems[i]] != rawCounts[rawSubsystems[j]] {
			return rawCounts[rawSubsystems[i]] > rawCounts[rawSubsystems[j]]
		}
		return rawSubsystems[i] < rawSubsystems[j]
	})
	kept := map[string]bool{}
	for i, id := range rawSubsystems {
		if i < maxSubsystems-1 || len(rawSubsystems) <= maxSubsystems {
			kept[id] = true
		}
	}
	subsystemFor := func(rel string) string {
		id := subsystemForPath(rel)
		if kept[id] {
			return id
		}
		return "other"
	}
	if len(rawSubsystems) > maxSubsystems {
		kept["other"] = true
	}
	subsystemCounts := map[string]int{}
	for _, entry := range allEntries {
		subsystemCounts[subsystemFor(entry.rel)]++
	}
	subsystemIDs := make([]string, 0, len(subsystemCounts))
	for id := range subsystemCounts {
		subsystemIDs = append(subsystemIDs, id)
	}
	sort.Slice(subsystemIDs, func(i, j int) bool {
		if subsystemIDs[i] == "other" && subsystemIDs[j] != "other" {
			return false
		}
		if subsystemIDs[j] == "other" && subsystemIDs[i] != "other" {
			return true
		}
		if subsystemCounts[subsystemIDs[i]] != subsystemCounts[subsystemIDs[j]] {
			return subsystemCounts[subsystemIDs[i]] > subsystemCounts[subsystemIDs[j]]
		}
		return subsystemIDs[i] < subsystemIDs[j]
	})
	subsystemOrder := map[string]int{}
	for i, id := range subsystemIDs {
		subsystemOrder[id] = i
	}

	b := &graphBuilder{nodeIndex: map[string]int{}}
	subsystems := make([]Subsystem, 0, len(subsystemIDs))
	anchors := map[string][3]float64{}
	for i, id := range subsystemIDs {
		anchor := subsystemAnchor(i, len(subsystemIDs))
		anchors[id] = anchor
		subsystems = append(subsystems, Subsystem{ID: id, Label: id, Position: anchor})
		node := Node{
			ID:        "subsystem:" + id,
			Label:     id,
			Kind:      NodeSubsystem,
			Subsystem: id,
			Position:  anchor,
		}
		b.addNode(node)
	}

	// Parse selected source files up front so nodes and edges are built from a
	// stable, sorted view of the repository.
	parsedByRel := map[string]parsedFile{}
	parseFailures := 0
	for _, entry := range sources {
		src, readErr := os.ReadFile(filepath.Join(root, filepath.FromSlash(entry.rel)))
		if readErr != nil {
			parseFailures++
			parsedByRel[entry.rel] = parsedFile{RelPath: entry.rel, Language: entry.language}
			continue
		}
		parsed, parseErr := parseSource(entry.rel, src)
		if parseErr != nil {
			parseFailures++
		}
		parsedByRel[entry.rel] = parsed
	}

	type moduleEntry struct {
		candidate
		subsystem string
		parsed    parsedFile
		lines     int
	}
	modules := make([]moduleEntry, 0, len(allEntries))
	for _, entry := range sources {
		parsed := parsedByRel[entry.rel]
		modules = append(modules, moduleEntry{candidate: entry, subsystem: subsystemFor(entry.rel), parsed: parsed, lines: parsed.Lines})
	}
	for _, entry := range append(append([]candidate{}, manifests...), docs...) {
		modules = append(modules, moduleEntry{candidate: entry, subsystem: subsystemFor(entry.rel)})
	}
	sort.SliceStable(modules, func(i, j int) bool {
		left, right := subsystemOrder[modules[i].subsystem], subsystemOrder[modules[j].subsystem]
		if left != right {
			return left < right
		}
		return modules[i].rel < modules[j].rel
	})

	childrenBySubsystem := map[string][]int{}
	for i := range modules {
		childrenBySubsystem[modules[i].subsystem] = append(childrenBySubsystem[modules[i].subsystem], i)
	}
	for i := range modules {
		m := &modules[i]
		siblings := childrenBySubsystem[m.subsystem]
		childIndex := 0
		for _, idx := range siblings {
			if idx == i {
				break
			}
			childIndex++
		}
		radius := 3.8 + 1.7*math.Sqrt(float64(len(siblings)))
		position := addScaled(anchors[m.subsystem], fibonacciUnit(childIndex, len(siblings)), radius)
		nodeID := m.kind + ":" + m.rel
		label := path.Base(m.rel)
		node := Node{
			ID:            nodeID,
			Label:         label,
			QualifiedName: m.rel,
			Kind:          m.kind,
			Subsystem:     m.subsystem,
			Language:      m.language,
			Path:          m.rel,
			Lines:         m.lines,
			Position:      position,
		}
		b.addNode(node)
		b.addEdge(Edge{
			Source:     "subsystem:" + m.subsystem,
			Target:     nodeID,
			Relation:   EdgeContains,
			Provenance: ProvenanceExtracted,
			Confidence: 1,
			Reason:     fmt.Sprintf("belongs to subsystem %s", m.subsystem),
			Path:       m.rel,
		})
	}

	// Index modules for import resolution.
	moduleNodeID := map[string]string{}
	moduleKind := map[string]string{}
	for i := range modules {
		m := &modules[i]
		if m.kind != NodeModule {
			continue
		}
		id := m.kind + ":" + m.rel
		moduleNodeID[m.rel] = id
		moduleKind[m.rel] = m.language
	}
	goDirs := map[string][]string{}
	for _, m := range modules {
		if m.kind == NodeModule && m.language == "Go" {
			dir := path.Dir(m.rel)
			goDirs[dir] = append(goDirs[dir], m.rel)
		}
	}
	for dir := range goDirs {
		sort.Strings(goDirs[dir])
	}

	type selectedSymbol struct {
		raw    rawSymbol
		nodeID string
	}
	selectedSymbols := map[string][]selectedSymbol{}
	usedNodeIDs := map[string]bool{}
	for _, node := range b.nodes {
		usedNodeIDs[node.ID] = true
	}
	totalSymbols := 0
	for i := range modules {
		m := &modules[i]
		if m.kind != NodeModule {
			continue
		}
		symbols := selectSymbols(m.parsed.Symbols)
		if len(symbols) < len(m.parsed.Symbols) {
			b.symbolsOmited += len(m.parsed.Symbols) - len(symbols)
		}
		remaining := maxTotalSymbols - totalSymbols
		remainingNodes := maxNodes - len(b.nodes)
		if remaining <= 0 || remainingNodes <= 0 {
			b.symbolsOmited += len(symbols)
			continue
		}
		if len(symbols) > remaining {
			b.symbolsOmited += len(symbols) - remaining
			symbols = symbols[:remaining]
		}
		if len(symbols) > remainingNodes {
			b.symbolsOmited += len(symbols) - remainingNodes
			symbols = symbols[:remainingNodes]
		}
		moduleIndex := b.nodeIndex[m.kind+":"+m.rel]
		modulePos := b.nodes[moduleIndex].Position
		orbitRadius := 1.55 + 0.5*math.Sqrt(float64(len(symbols)))
		for j, sym := range symbols {
			nodeID := fmt.Sprintf("symbol:%s#%s", m.rel, sym.Name)
			if usedNodeIDs[nodeID] {
				nodeID = fmt.Sprintf("symbol:%s#%s:%d", m.rel, sym.Name, sym.StartLine)
			}
			for usedNodeIDs[nodeID] {
				nodeID += "'"
			}
			usedNodeIDs[nodeID] = true
			position := addScaled(modulePos, fibonacciUnit(j, len(symbols)), orbitRadius)
			node := Node{
				ID:            nodeID,
				Label:         sym.Name,
				QualifiedName: m.rel + ":" + sym.Name,
				Kind:          NodeSymbol,
				SymbolKind:    sym.Kind,
				Subsystem:     m.subsystem,
				Language:      m.language,
				Path:          m.rel,
				StartLine:     sym.StartLine,
				EndLine:       sym.EndLine,
				Degree:        0,
				Exported:      sym.Exported,
				Position:      position,
			}
			b.addNode(node)
			selectedSymbols[m.rel] = append(selectedSymbols[m.rel], selectedSymbol{raw: sym, nodeID: nodeID})
			totalSymbols++
			b.addEdge(Edge{
				Source:     m.kind + ":" + m.rel,
				Target:     nodeID,
				Relation:   EdgeContains,
				Provenance: ProvenanceExtracted,
				Confidence: 1,
				Reason:     fmt.Sprintf("declared in %s", m.rel),
				Path:       m.rel,
				Line:       sym.StartLine,
			})
		}
	}

	// Resolve imports for indexed source modules.
	aliasDirs := map[string]map[string]string{}
	for _, m := range modules {
		if m.kind != NodeModule {
			continue
		}
		for _, imp := range m.parsed.Imports {
			switch m.language {
			case "Go":
				dir, ok := resolveGoImport(imp.Spec, goDirs)
				if !ok {
					continue
				}
				alias := imp.Alias
				if alias == "" {
					alias = path.Base(imp.Spec)
				}
				if alias != "_" && alias != "." {
					if aliasDirs[m.rel] == nil {
						aliasDirs[m.rel] = map[string]string{}
					}
					if _, exists := aliasDirs[m.rel][alias]; !exists {
						aliasDirs[m.rel][alias] = dir
					}
				}
				targetRel := goDirs[dir][0]
				if targetRel == m.rel {
					continue
				}
				b.addEdge(Edge{
					Source:     moduleNodeID[m.rel],
					Target:     moduleNodeID[targetRel],
					Relation:   EdgeImports,
					Provenance: ProvenanceExtracted,
					Confidence: 1,
					Reason:     fmt.Sprintf("imports %q", imp.Spec),
					Path:       m.rel,
					Line:       imp.Line,
				})
			case "TypeScript", "JavaScript":
				target := resolveJSImport(m.rel, imp.Spec, moduleNodeID)
				if target == "" || target == m.rel {
					continue
				}
				b.addEdge(Edge{
					Source:     moduleNodeID[m.rel],
					Target:     moduleNodeID[target],
					Relation:   EdgeImports,
					Provenance: ProvenanceExtracted,
					Confidence: 1,
					Reason:     fmt.Sprintf("imports %q", imp.Spec),
					Path:       m.rel,
					Line:       imp.Line,
				})
			case "Python":
				target := resolvePythonImport(m.rel, imp.Spec, moduleNodeID)
				if target == "" || target == m.rel {
					continue
				}
				b.addEdge(Edge{
					Source:     moduleNodeID[m.rel],
					Target:     moduleNodeID[target],
					Relation:   EdgeImports,
					Provenance: ProvenanceExtracted,
					Confidence: 1,
					Reason:     fmt.Sprintf("imports %q", imp.Spec),
					Path:       m.rel,
					Line:       imp.Line,
				})
			}
		}
	}

	// Resolve calls inside indexed Go packages. This is deliberately narrow:
	// same-package functions and exported functions of imported packages.
	dirSymbols := map[string]map[string]string{}
	for rel, symbols := range selectedSymbols {
		if moduleKind[rel] != "Go" {
			continue
		}
		dir := path.Dir(rel)
		for _, sym := range symbols {
			if sym.raw.Kind != "function" {
				continue
			}
			if dirSymbols[dir] == nil {
				dirSymbols[dir] = map[string]string{}
			}
			if _, exists := dirSymbols[dir][sym.raw.Name]; !exists {
				dirSymbols[dir][sym.raw.Name] = sym.nodeID
			}
		}
	}
	goFiles := make([]string, 0, len(selectedSymbols))
	for rel := range selectedSymbols {
		if moduleKind[rel] == "Go" {
			goFiles = append(goFiles, rel)
		}
	}
	sort.Strings(goFiles)
callLoop:
	for _, rel := range goFiles {
		aliases := aliasDirs[rel]
		for _, sym := range selectedSymbols[rel] {
			for _, call := range sym.raw.Calls {
				if call.Func == "" || b.callEdges >= maxCallEdges {
					if b.callEdges >= maxCallEdges {
						break callLoop
					}
					continue
				}
				if call.Alias != "" {
					dir, ok := aliases[call.Alias]
					if !ok {
						continue
					}
					target := dirSymbols[dir][call.Func]
					if target == "" || target == sym.nodeID {
						continue
					}
					if b.addEdge(Edge{
						Source:     sym.nodeID,
						Target:     target,
						Relation:   EdgeCalls,
						Provenance: ProvenanceInferred,
						Confidence: 0.8,
						Reason:     fmt.Sprintf("calls %s.%s through a package import", call.Alias, call.Func),
						Path:       rel,
						Line:       call.Line,
					}) {
						b.callEdges++
					}
					continue
				}
				dir := path.Dir(rel)
				target := dirSymbols[dir][call.Func]
				if target == "" || target == sym.nodeID {
					continue
				}
				if b.addEdge(Edge{
					Source:     sym.nodeID,
					Target:     target,
					Relation:   EdgeCalls,
					Provenance: ProvenanceInferred,
					Confidence: 0.85,
					Reason:     fmt.Sprintf("calls %s in the same package", call.Func),
					Path:       rel,
					Line:       call.Line,
				}) {
					b.callEdges++
				}
			}
		}
	}

	// Compute degrees and node counts.
	for _, edge := range b.edges {
		if idx, ok := b.nodeIndex[edge.Source]; ok {
			b.nodes[idx].Degree++
		}
		if idx, ok := b.nodeIndex[edge.Target]; ok {
			b.nodes[idx].Degree++
		}
	}
	subsystemNodeCounts := map[string]int{}
	languageFiles := map[string]int{}
	languageLines := map[string]int{}
	for _, node := range b.nodes {
		if node.Kind == NodeSubsystem {
			continue
		}
		subsystemNodeCounts[node.Subsystem]++
		if node.Kind == NodeModule {
			languageFiles[node.Language]++
			languageLines[node.Language] += node.Lines
		}
	}
	for i := range subsystems {
		subsystems[i].NodeCount = subsystemNodeCounts[subsystems[i].ID]
	}

	languages := make([]LanguageCount, 0, len(languageFiles))
	for lang, files := range languageFiles {
		languages = append(languages, LanguageCount{Language: lang, Files: files, Lines: languageLines[lang]})
	}
	sort.Slice(languages, func(i, j int) bool { return languages[i].Language < languages[j].Language })

	hubs := buildHubs(b.nodes)
	cycles := findImportCycles(b.nodes, b.edges)

	limitations := make([]string, 0, 6)
	truncated := false
	if sourceCandidates > len(sources) {
		truncated = true
		limitations = append(limitations, fmt.Sprintf("indexed %d of %d source files, prioritizing larger non-test files", len(sources), sourceCandidates))
	}
	if manifestCandidates > len(manifests) {
		truncated = true
		limitations = append(limitations, fmt.Sprintf("indexed %d of %d manifests and workflows", len(manifests), manifestCandidates))
	}
	if docCandidates > len(docs) {
		truncated = true
		limitations = append(limitations, fmt.Sprintf("indexed %d of %d documentation files", len(docs), docCandidates))
	}
	if b.symbolsOmited > 0 {
		truncated = true
		limitations = append(limitations, fmt.Sprintf("omitted %d symbols beyond the per-file and total symbol budget", b.symbolsOmited))
	}
	if b.edgesTrunc || b.callEdges >= maxCallEdges {
		truncated = true
		limitations = append(limitations, "edge budget reached; some imports or calls are not shown")
	}
	if parseFailures > 0 {
		limitations = append(limitations, fmt.Sprintf("%d source files could not be fully parsed", parseFailures))
	}
	if skippedLarge > 0 {
		limitations = append(limitations, fmt.Sprintf("skipped %d empty or oversized files", skippedLarge))
	}
	if walkTruncated {
		truncated = true
		limitations = append(limitations, fmt.Sprintf("stopped walking after %d files", maxWalkEntries))
	}
	limitations = append(limitations, "call edges cover Go packages only; imports are resolved for Go, TypeScript/JavaScript, and Python")

	if len(rawSubsystems) > maxSubsystems {
		truncated = true
		limitations = append(limitations, fmt.Sprintf("grouped %d smaller subsystems into \"other\"", len(rawSubsystems)-(maxSubsystems-1)))
	}

	snapshot := Snapshot{
		SchemaVersion:    SchemaVersion,
		ExtractorVersion: ExtractorVersion,
		Revision:         revision,
		Stats: Stats{
			FilesScanned:     filesScanned,
			SourceCandidates: sourceCandidates,
			FilesIndexed:     len(sources),
			Nodes:            len(b.nodes),
			Edges:            len(b.edges),
			Symbols:          totalSymbols,
			Subsystems:       len(subsystems),
			Truncated:        truncated,
			Languages:        languages,
		},
		Limitations: limitations,
		Subsystems:  subsystems,
		Nodes:       b.nodes,
		Edges:       b.edges,
		Insights: Insights{
			Hubs:   hubs,
			Cycles: cycles,
		},
	}
	return snapshot, nil
}

func (b *graphBuilder) addNode(node Node) {
	b.nodeIndex[node.ID] = len(b.nodes)
	b.nodes = append(b.nodes, node)
}

func selectSymbols(symbols []rawSymbol) []rawSymbol {
	if len(symbols) <= maxSymbolsPerFile {
		return append([]rawSymbol(nil), symbols...)
	}
	ranked := append([]rawSymbol(nil), symbols...)
	sort.SliceStable(ranked, func(i, j int) bool {
		if ranked[i].Exported != ranked[j].Exported {
			return ranked[i].Exported
		}
		if ranked[i].StartLine != ranked[j].StartLine {
			return ranked[i].StartLine < ranked[j].StartLine
		}
		return ranked[i].Name < ranked[j].Name
	})
	return ranked[:maxSymbolsPerFile]
}

func isTestPath(rel string) bool {
	base := strings.ToLower(path.Base(rel))
	if strings.Contains(base, "_test.go") || strings.Contains(base, ".test.") || strings.Contains(base, ".spec.") {
		return true
	}
	if strings.HasPrefix(base, "test_") || strings.HasPrefix(base, "conftest.py") {
		return true
	}
	return strings.HasPrefix(rel, "tests/") || strings.HasPrefix(rel, "test/")
}

func manifestKind(rel string) string {
	base := strings.ToLower(path.Base(rel))
	if strings.HasPrefix(rel, ".github/workflows/") && (strings.HasSuffix(base, ".yml") || strings.HasSuffix(base, ".yaml")) {
		return "workflow"
	}
	switch base {
	case "go.mod", "package.json", "pyproject.toml", "requirements.txt",
		"cargo.toml", "pom.xml", "build.gradle", "build.gradle.kts",
		"compose.yml", "compose.yaml", "docker-compose.yml", "docker-compose.yaml",
		"makefile", "gemfile", "composer.json", "pubspec.yaml", "mix.exs":
		return "manifest"
	}
	if strings.HasPrefix(base, "dockerfile") {
		return "manifest"
	}
	return ""
}

func isDocPath(rel string) bool {
	if rel == "README.md" {
		return true
	}
	return strings.HasPrefix(rel, "docs/") && strings.HasSuffix(strings.ToLower(rel), ".md")
}

// subsystemForPath groups files into functional areas. Container directories
// such as internal/ keep their first child; UI roots keep a third level when
// they have one (for example web/src/graph).
func subsystemForPath(rel string) string {
	dir := path.Dir(rel)
	if dir == "." || dir == "" {
		return "root"
	}
	segs := strings.Split(dir, "/")
	switch segs[0] {
	case "internal", "pkg", "cmd", "packages", "services", "apps", "crates", "modules":
		if len(segs) >= 2 {
			return segs[0] + "/" + segs[1]
		}
		return segs[0]
	case "web", "app", "client", "frontend", "ui":
		if len(segs) >= 3 && segs[1] == "src" {
			return segs[0] + "/" + segs[1] + "/" + segs[2]
		}
		if len(segs) >= 2 {
			return segs[0] + "/" + segs[1]
		}
		return segs[0]
	case "docs", "migrations", "deploy", "eval", "demo", "scripts", ".github", "examples", "testdata":
		return segs[0]
	}
	return segs[0]
}

// resolveGoImport matches an import path to the longest indexed directory
// suffix, for example github.com/org/repo/internal/api -> internal/api.
func resolveGoImport(spec string, goDirs map[string][]string) (string, bool) {
	best := ""
	for dir := range goDirs {
		if dir == "." {
			continue
		}
		if spec == dir || strings.HasSuffix(spec, "/"+dir) {
			if len(dir) > len(best) {
				best = dir
			}
		}
	}
	if best == "" {
		return "", false
	}
	return best, true
}

func jsImportCandidates(base string) []string {
	candidates := []string{base, base + ".ts", base + ".tsx", base + ".js", base + ".jsx", base + ".mjs", base + ".cjs"}
	if strings.HasSuffix(base, ".js") {
		without := strings.TrimSuffix(base, ".js")
		candidates = append(candidates, without+".ts", without+".tsx")
	}
	for _, ext := range []string{".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"} {
		candidates = append(candidates, path.Join(base, "index"+ext))
	}
	return candidates
}

func resolveJSImport(fromRel, spec string, moduleNodeID map[string]string) string {
	var candidates []string
	if strings.HasPrefix(spec, "@") || strings.HasPrefix(spec, "~") {
		rest := strings.TrimPrefix(strings.TrimPrefix(spec, "@"), "~")
		rest = strings.TrimPrefix(rest, "/")
		for _, root := range []string{"src/", "app/", "web/src/", ""} {
			candidates = append(candidates, jsImportCandidates(path.Clean(root+rest))...)
		}
	} else if strings.HasPrefix(spec, ".") {
		base := path.Clean(path.Join(path.Dir(fromRel), spec))
		candidates = jsImportCandidates(base)
	} else {
		// Common baseUrl-style imports ("components/Foo", "api/client").
		for _, root := range []string{"src/", "app/", "web/src/", ""} {
			candidates = append(candidates, jsImportCandidates(path.Clean(root+spec))...)
		}
	}
	for _, candidate := range candidates {
		if _, ok := moduleNodeID[candidate]; ok {
			return candidate
		}
	}
	return ""
}

func resolvePythonImport(fromRel, spec string, moduleNodeID map[string]string) string {
	var candidates []string
	if strings.HasPrefix(spec, ".") {
		dots := 0
		for dots < len(spec) && spec[dots] == '.' {
			dots++
		}
		rest := spec[dots:]
		baseDir := path.Dir(fromRel)
		for i := 1; i < dots; i++ {
			baseDir = path.Dir(baseDir)
		}
		if rest == "" {
			candidates = []string{path.Join(baseDir, "__init__.py")}
		} else {
			base := path.Join(baseDir, strings.ReplaceAll(rest, ".", "/"))
			candidates = []string{base + ".py", path.Join(base, "__init__.py"), base}
		}
	} else {
		base := strings.ReplaceAll(spec, ".", "/")
		candidates = []string{base + ".py", path.Join(base, "__init__.py"), base}
	}
	for _, candidate := range candidates {
		if _, ok := moduleNodeID[candidate]; ok {
			return candidate
		}
	}
	return ""
}

func buildHubs(nodes []Node) []Hub {
	candidates := make([]Node, 0, len(nodes))
	for _, node := range nodes {
		if node.Kind == NodeSubsystem || node.Degree == 0 {
			continue
		}
		candidates = append(candidates, node)
	}
	sort.SliceStable(candidates, func(i, j int) bool {
		if candidates[i].Degree != candidates[j].Degree {
			return candidates[i].Degree > candidates[j].Degree
		}
		if candidates[i].Label != candidates[j].Label {
			return candidates[i].Label < candidates[j].Label
		}
		return candidates[i].ID < candidates[j].ID
	})
	if len(candidates) > maxHubCount {
		candidates = candidates[:maxHubCount]
	}
	hubs := make([]Hub, 0, len(candidates))
	for _, node := range candidates {
		hubs = append(hubs, Hub{
			ID:        node.ID,
			Label:     node.Label,
			Kind:      node.Kind,
			Subsystem: node.Subsystem,
			Degree:    node.Degree,
			Path:      node.Path,
		})
	}
	return hubs
}

func findImportCycles(nodes []Node, edges []Edge) [][]string {
	modules := map[string]bool{}
	for _, node := range nodes {
		if node.Kind == NodeModule {
			modules[node.ID] = true
		}
	}
	adjacency := map[string][]string{}
	for _, edge := range edges {
		if edge.Relation != EdgeImports {
			continue
		}
		if !modules[edge.Source] || !modules[edge.Target] || edge.Source == edge.Target {
			continue
		}
		adjacency[edge.Source] = append(adjacency[edge.Source], edge.Target)
	}
	all := make([]string, 0, len(adjacency))
	for id := range adjacency {
		all = append(all, id)
		sort.Strings(adjacency[id])
	}
	sort.Strings(all)
	const (
		white = 0
		gray  = 1
		black = 2
	)
	color := map[string]int{}
	stack := []string{}
	stackIndex := map[string]int{}
	seen := map[string]bool{}
	var cycles [][]string
	var visit func(string)
	visit = func(id string) {
		if len(cycles) >= maxCycleCount {
			return
		}
		color[id] = gray
		stackIndex[id] = len(stack)
		stack = append(stack, id)
		for _, next := range adjacency[id] {
			if len(cycles) >= maxCycleCount {
				break
			}
			switch color[next] {
			case white:
				visit(next)
			case gray:
				start := stackIndex[next]
				cycle := append([]string(nil), stack[start:]...)
				if len(cycle) <= maxCycleLength {
					canonical := canonicalCycle(cycle)
					key := strings.Join(canonical, "\x00")
					if !seen[key] {
						seen[key] = true
						cycles = append(cycles, canonical)
					}
				}
			}
		}
		stack = stack[:len(stack)-1]
		delete(stackIndex, id)
		color[id] = black
	}
	for _, id := range all {
		if color[id] == white {
			visit(id)
		}
	}
	sort.SliceStable(cycles, func(i, j int) bool {
		left, right := strings.Join(cycles[i], "|"), strings.Join(cycles[j], "|")
		return left < right
	})
	return cycles
}

func canonicalCycle(cycle []string) []string {
	if len(cycle) == 0 {
		return cycle
	}
	best := 0
	for i := 1; i < len(cycle); i++ {
		if cycle[i] < cycle[best] {
			best = i
		}
	}
	out := make([]string, 0, len(cycle))
	out = append(out, cycle[best:]...)
	out = append(out, cycle[:best]...)
	return out
}
