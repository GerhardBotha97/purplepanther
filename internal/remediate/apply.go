package remediate

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Finding is the minimal finding data needed to plan and apply a fix.
type Finding struct {
	ID          string
	Engine      string
	Fingerprint string
	Title       string
	Description string
	Severity    string
	CWE         string
	Path        string
	StartLine   int
	EndLine     int
	Evidence    map[string]any
}

// ItemResult describes the automated outcome for one finding.
type ItemResult struct {
	FindingID string
	Status    string
	Detail    string
}

// SASTFixer optionally produces an AI-generated code fix for one finding.
// It runs after deterministic fixes have been flushed to disk.
type SASTFixer func(finding Finding) (fixed bool, detail string, changedFiles []string, err error)

// Result is the outcome of applying fixes to a workspace.
type Result struct {
	Items        []ItemResult
	ChangedFiles []string
	FixedCount   int
	ManualCount  int
	SkippedCount int
}

// Apply edits the checked-out workspace in place for findings with a
// deterministic remediation adapter. Findings that require a human remain
// represented in the result with status "manual".
func Apply(root string, findings []Finding) (Result, error) {
	return ApplyWithSAST(root, findings, nil)
}

// ApplyWithSAST runs deterministic fixes and delegates AI SAST findings to the
// supplied model-backed fixer. A failed SAST fix is recorded as manual rather
// than failing the entire remediation.
func ApplyWithSAST(root string, findings []Finding, fixer SASTFixer) (Result, error) {
	ws := &workspace{
		root:    root,
		files:   map[string]*fileState{},
		changed: map[string]bool{},
	}
	result := Result{Items: make([]ItemResult, len(findings))}
	for i, finding := range findings {
		item := ItemResult{FindingID: finding.ID, Status: "manual"}
		switch finding.Engine {
		case "sca":
			fixed, detail, err := fixDependency(ws, finding)
			if err != nil {
				return Result{}, err
			}
			if fixed {
				item.Status = "fixed"
			}
			item.Detail = detail
		case "betterleaks":
			fixed, detail, err := fixSecret(ws, finding)
			if err != nil {
				return Result{}, err
			}
			if fixed {
				item.Status = "fixed"
			} else {
				item.Status = "skipped"
			}
			item.Detail = detail
		case "license":
			item.Detail = licenseDetail(finding)
		case "ai_sast":
			item.Detail = "Manual code fix required; no AI remediation provider is configured."
			if suggestion := stringValue(finding.Evidence, "remediation"); suggestion != "" {
				item.Detail = "Manual code fix required. Suggested fix: " + suggestion
			}
		default:
			item.Status = "skipped"
			item.Detail = fmt.Sprintf("No automated remediation adapter for engine %q.", finding.Engine)
		}
		result.Items[i] = item
	}
	if err := ws.flush(); err != nil {
		return Result{}, err
	}

	changed := map[string]bool{}
	for rel := range ws.changed {
		changed[rel] = true
	}
	if fixer != nil {
		for i, finding := range findings {
			if finding.Engine != "ai_sast" {
				continue
			}
			fixed, detail, files, err := fixer(finding)
			if err != nil {
				result.Items[i] = ItemResult{
					FindingID: finding.ID,
					Status:    "manual",
					Detail:    "AI-generated fix was not applied: " + err.Error(),
				}
				continue
			}
			if fixed {
				result.Items[i] = ItemResult{FindingID: finding.ID, Status: "fixed", Detail: detail}
				for _, rel := range files {
					if rel != "" {
						changed[rel] = true
					}
				}
			} else {
				result.Items[i] = ItemResult{FindingID: finding.ID, Status: "manual", Detail: detail}
			}
		}
	}

	for _, item := range result.Items {
		switch item.Status {
		case "fixed":
			result.FixedCount++
		case "skipped":
			result.SkippedCount++
		default:
			result.ManualCount++
		}
	}
	for rel := range changed {
		result.ChangedFiles = append(result.ChangedFiles, rel)
	}
	sort.Strings(result.ChangedFiles)
	return result, nil
}

type fileState struct {
	rel   string
	path  string
	mode  fs.FileMode
	data  []byte
	dirty bool
}

type workspace struct {
	root    string
	files   map[string]*fileState
	changed map[string]bool
}

func (w *workspace) load(rel string) (*fileState, error) {
	rel = filepath.ToSlash(strings.TrimPrefix(filepath.Clean(filepath.FromSlash(rel)), string(filepath.Separator)))
	if rel == "" || rel == "." {
		return nil, fmt.Errorf("empty file path")
	}
	if cached, ok := w.files[rel]; ok {
		return cached, nil
	}
	full, err := securePath(w.root, rel)
	if err != nil {
		return nil, err
	}
	info, err := os.Lstat(full)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || info.IsDir() {
		return nil, fmt.Errorf("%s is not a regular file", rel)
	}
	data, err := os.ReadFile(full)
	if err != nil {
		return nil, err
	}
	state := &fileState{rel: rel, path: full, mode: info.Mode().Perm(), data: data}
	w.files[rel] = state
	return state, nil
}

func (w *workspace) markChanged(state *fileState) {
	state.dirty = true
	w.changed[state.rel] = true
}

func (w *workspace) flush() error {
	rels := make([]string, 0, len(w.changed))
	for rel := range w.changed {
		rels = append(rels, rel)
	}
	sort.Strings(rels)
	for _, rel := range rels {
		state := w.files[rel]
		if state == nil || !state.dirty {
			continue
		}
		if err := os.WriteFile(state.path, state.data, state.mode); err != nil {
			return fmt.Errorf("write %s: %w", rel, err)
		}
	}
	return nil
}

func securePath(root, rel string) (string, error) {
	if rel == "" || filepath.IsAbs(rel) {
		return "", fmt.Errorf("invalid repository path")
	}
	clean := filepath.Clean(filepath.FromSlash(rel))
	if clean == "." || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("path escapes repository root")
	}
	full := filepath.Join(root, clean)
	rootAbs, err := filepath.Abs(root)
	if err != nil {
		return "", err
	}
	fullAbs, err := filepath.Abs(full)
	if err != nil {
		return "", err
	}
	relative, err := filepath.Rel(rootAbs, fullAbs)
	if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("path escapes repository root")
	}
	resolvedRoot, err := filepath.EvalSymlinks(rootAbs)
	if err != nil {
		return "", err
	}
	resolvedFull, err := filepath.EvalSymlinks(fullAbs)
	if err != nil {
		return "", err
	}
	relative, err = filepath.Rel(resolvedRoot, resolvedFull)
	if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("path escapes repository root")
	}
	return resolvedFull, nil
}

func fixDependency(ws *workspace, finding Finding) (bool, string, error) {
	fixedVersion := stringValue(finding.Evidence, "fixed_version")
	ecosystem := stringValue(finding.Evidence, "ecosystem")
	name := stringValue(finding.Evidence, "name")
	version := stringValue(finding.Evidence, "version")
	if (ecosystem == "" || name == "" || version == "") && finding.Evidence != nil {
		if purl := stringValue(finding.Evidence, "package"); purl != "" {
			pEco, pName, pVersion := parsePURL(purl)
			if ecosystem == "" {
				ecosystem = pEco
			}
			if name == "" {
				name = pName
			}
			if version == "" {
				version = pVersion
			}
		}
	}
	if fixedVersion == "" {
		return false, "No fixed version is recorded for this advisory; manual upgrade required.", nil
	}
	if name == "" || version == "" {
		return false, "Finding is missing package identity; manual upgrade required.", nil
	}
	if version == fixedVersion {
		return false, "Package is already at the recorded fixed version.", nil
	}
	switch {
	case ecosystem == "npm" && strings.HasSuffix(finding.Path, "package-lock.json"):
		return fixNPMLock(ws, finding.Path, name, version, fixedVersion)
	case ecosystem == "PyPI" && strings.HasSuffix(finding.Path, "requirements.txt"):
		return fixRequirements(ws, finding.Path, name, version, fixedVersion)
	case ecosystem == "Go" && strings.HasSuffix(finding.Path, "go.mod"):
		return fixGoMod(ws, finding.Path, name, version, fixedVersion)
	case ecosystem == "crates.io" && strings.HasSuffix(finding.Path, "Cargo.lock"):
		return fixCargoLock(ws, finding.Path, name, version, fixedVersion)
	case ecosystem == "Maven" && strings.HasSuffix(finding.Path, "pom.xml"):
		return fixPomXML(ws, finding.Path, name, version, fixedVersion)
	case ecosystem == "Maven" && strings.HasSuffix(finding.Path, "gradle.lockfile"):
		return fixGradleLockfile(ws, finding.Path, name, version, fixedVersion)
	case ecosystem == "NuGet" && strings.HasSuffix(finding.Path, "packages.lock.json"):
		return fixNuGetLock(ws, finding.Path, name, version, fixedVersion)
	case ecosystem == "RubyGems" && strings.HasSuffix(finding.Path, "Gemfile.lock"):
		return fixGemfileLock(ws, finding.Path, name, version, fixedVersion)
	case ecosystem == "Packagist" && strings.HasSuffix(finding.Path, "composer.lock"):
		return fixComposerLock(ws, finding.Path, name, version, fixedVersion)
	case ecosystem == "SwiftURL" && strings.HasSuffix(finding.Path, "Package.resolved"):
		return fixPackageResolved(ws, finding.Path, name, version, fixedVersion)
	case ecosystem == "Pub" && strings.HasSuffix(finding.Path, "pubspec.lock"):
		return fixPubspecLock(ws, finding.Path, name, version, fixedVersion)
	case ecosystem == "Hex" && strings.HasSuffix(finding.Path, "mix.lock"):
		return fixMixLock(ws, finding.Path, name, version, fixedVersion)
	default:
		return false, fmt.Sprintf("No automated remediation adapter for %s in %s.", ecosystem, finding.Path), nil
	}
}

func fixSecret(ws *workspace, finding Finding) (bool, string, error) {
	if finding.Path == "" || finding.StartLine <= 0 {
		return false, "Finding has no file location for automated removal.", nil
	}
	state, err := ws.load(finding.Path)
	if err != nil {
		return false, fmt.Sprintf("Could not open %s: %v", finding.Path, err), nil
	}
	lines := strings.Split(string(state.data), "\n")
	start := finding.StartLine
	end := finding.EndLine
	if end < start {
		end = start
	}
	if start < 1 || start > len(lines) {
		return false, fmt.Sprintf("Line %d is outside %s.", start, finding.Path), nil
	}
	if end > len(lines) {
		end = len(lines)
	}
	changed := false
	for i := start - 1; i <= end-1; i++ {
		if lines[i] != "" {
			lines[i] = ""
			changed = true
		}
	}
	if !changed {
		return false, "Line content is already absent.", nil
	}
	state.data = []byte(strings.Join(lines, "\n"))
	ws.markChanged(state)
	if end > start {
		return true, fmt.Sprintf("Removed detected secret content at %s:%d-%d.", finding.Path, start, end), nil
	}
	return true, fmt.Sprintf("Removed detected secret content at %s:%d.", finding.Path, start), nil
}

func licenseDetail(finding Finding) string {
	license := stringValue(finding.Evidence, "license")
	if license == "" {
		license = "unknown"
	}
	status := stringValue(finding.Evidence, "status")
	if status == "" {
		if strings.Contains(strings.ToLower(finding.Title), "denied") {
			status = "denied"
		} else if strings.Contains(strings.ToLower(finding.Title), "missing") {
			status = "missing"
		}
	}
	switch status {
	case "denied":
		return fmt.Sprintf("License %s is denied by policy; replace or remove this dependency manually.", license)
	case "missing":
		return "Dependency has no license metadata; confirm the upstream license or replace it manually."
	default:
		return "License policy finding requires a manual dependency or policy decision."
	}
}

func fixNPMLock(ws *workspace, rel, name, oldVersion, newVersion string) (bool, string, error) {
	state, err := ws.load(rel)
	if err != nil {
		return false, fmt.Sprintf("Could not open %s: %v", rel, err), nil
	}
	decoder := json.NewDecoder(bytes.NewReader(state.data))
	decoder.UseNumber()
	var root map[string]any
	if err := decoder.Decode(&root); err != nil {
		return false, fmt.Sprintf("Could not parse %s: %v", rel, err), nil
	}
	updated := 0
	if packages, ok := root["packages"].(map[string]any); ok {
		for key, raw := range packages {
			entry, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			entryName, _ := entry["name"].(string)
			if entryName == "" {
				entryName = packageNameFromPath(key)
			}
			if entryName != name {
				continue
			}
			entryVersion, _ := entry["version"].(string)
			if entryVersion != oldVersion {
				continue
			}
			entry["version"] = newVersion
			// The integrity and tarball URL belong to the old version. Removing
			// them makes the package manager re-resolve the new version.
			delete(entry, "integrity")
			delete(entry, "resolved")
			updated++
		}
	}
	if deps, ok := root["dependencies"].(map[string]any); ok {
		updated += fixNPMLockDeps(deps, name, oldVersion, newVersion)
	}
	if updated == 0 {
		return false, fmt.Sprintf("Could not find %s@%s in %s.", name, oldVersion, rel), nil
	}
	encoded, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return false, "", err
	}
	state.data = append(encoded, '\n')
	ws.markChanged(state)

	manifestUpdated := false
	manifestRel := filepath.ToSlash(filepath.Join(filepath.Dir(rel), "package.json"))
	if manifestRel == "package.json" || !strings.HasPrefix(manifestRel, "../") {
		manifestState, loadErr := ws.load(manifestRel)
		if loadErr == nil {
			changed, err := updatePackageJSON(manifestState, name, oldVersion, newVersion)
			if err != nil {
				return false, "", err
			}
			if changed {
				ws.markChanged(manifestState)
				manifestUpdated = true
			}
		}
	}
	detail := fmt.Sprintf("Updated %s %s → %s in %s.", name, oldVersion, newVersion, rel)
	if manifestUpdated {
		detail += " Exact dependency pin updated in " + manifestRel + "."
	}
	return true, detail, nil
}

func fixNPMLockDeps(deps map[string]any, name, oldVersion, newVersion string) int {
	updated := 0
	for depName, raw := range deps {
		entry, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		if depName == name {
			if version, _ := entry["version"].(string); version == oldVersion {
				entry["version"] = newVersion
				delete(entry, "integrity")
				delete(entry, "resolved")
				updated++
			}
		}
		if nested, ok := entry["dependencies"].(map[string]any); ok {
			updated += fixNPMLockDeps(nested, name, oldVersion, newVersion)
		}
	}
	return updated
}

func updatePackageJSON(state *fileState, name, oldVersion, newVersion string) (bool, error) {
	decoder := json.NewDecoder(bytes.NewReader(state.data))
	decoder.UseNumber()
	var root map[string]any
	if err := decoder.Decode(&root); err != nil {
		return false, nil
	}
	changed := false
	for _, section := range []string{"dependencies", "devDependencies", "optionalDependencies"} {
		deps, ok := root[section].(map[string]any)
		if !ok {
			continue
		}
		value, ok := deps[name].(string)
		if !ok {
			continue
		}
		// Only rewrite exact pins. Ranges that already allow the fixed version
		// remain untouched and the lockfile carries the resolved version.
		if value == oldVersion {
			deps[name] = newVersion
			changed = true
		}
	}
	if !changed {
		return false, nil
	}
	encoded, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return false, err
	}
	state.data = append(encoded, '\n')
	return true, nil
}

var requirementLinePattern = regexp.MustCompile(`^(\s*)([A-Za-z0-9_.-]+)(\s*==\s*)([A-Za-z0-9_.+-]+)(.*)$`)

func fixRequirements(ws *workspace, rel, name, oldVersion, newVersion string) (bool, string, error) {
	state, err := ws.load(rel)
	if err != nil {
		return false, fmt.Sprintf("Could not open %s: %v", rel, err), nil
	}
	lines := strings.Split(string(state.data), "\n")
	updated := 0
	for i, line := range lines {
		match := requirementLinePattern.FindStringSubmatchIndex(line)
		if match == nil {
			continue
		}
		lineName := normalizePyPI(line[match[4]:match[5]])
		lineVersion := line[match[8]:match[9]]
		if lineName != normalizePyPI(name) || lineVersion != oldVersion {
			continue
		}
		lines[i] = line[:match[8]] + newVersion + line[match[9]:]
		updated++
	}
	if updated == 0 {
		return false, fmt.Sprintf("Could not find %s==%s in %s.", name, oldVersion, rel), nil
	}
	state.data = []byte(strings.Join(lines, "\n"))
	ws.markChanged(state)
	return true, fmt.Sprintf("Updated %s %s → %s in %s.", name, oldVersion, newVersion, rel), nil
}

func fixGoMod(ws *workspace, rel, name, oldVersion, newVersion string) (bool, string, error) {
	state, err := ws.load(rel)
	if err != nil {
		return false, fmt.Sprintf("Could not open %s: %v", rel, err), nil
	}
	if !strings.HasPrefix(newVersion, "v") {
		newVersion = "v" + newVersion
	}
	pattern := regexp.MustCompile(`(^|\s)` + regexp.QuoteMeta(oldVersion) + `(\s|$)`)
	lines := strings.Split(string(state.data), "\n")
	updated := 0
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "//") {
			continue
		}
		if line == "module "+name || strings.HasPrefix(strings.TrimSpace(line), "module ") {
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) < 2 {
			continue
		}
		moduleIndex := 0
		if fields[0] == "require" {
			moduleIndex = 1
		}
		if len(fields) <= moduleIndex+1 || fields[moduleIndex] != name || fields[moduleIndex+1] != oldVersion {
			continue
		}
		replaced := pattern.ReplaceAllString(line, "${1}"+newVersion+"${2}")
		if replaced != line {
			lines[i] = replaced
			updated++
		}
	}
	if updated == 0 {
		return false, fmt.Sprintf("Could not find %s %s in %s.", name, oldVersion, rel), nil
	}
	state.data = []byte(strings.Join(lines, "\n"))
	ws.markChanged(state)

	detail := fmt.Sprintf("Updated %s %s → %s in %s.", name, oldVersion, newVersion, rel)
	sumRel := filepath.ToSlash(filepath.Join(filepath.Dir(rel), "go.sum"))
	if sumState, loadErr := ws.load(sumRel); loadErr == nil {
		sumLines := strings.Split(string(sumState.data), "\n")
		kept := sumLines[:0]
		removed := 0
		for _, line := range sumLines {
			fields := strings.Fields(line)
			if len(fields) >= 2 && fields[0] == name && (fields[1] == oldVersion || fields[1] == oldVersion+"/go.mod") {
				removed++
				continue
			}
			kept = append(kept, line)
		}
		if removed > 0 {
			sumState.data = []byte(strings.Join(kept, "\n"))
			ws.markChanged(sumState)
			detail += fmt.Sprintf(" Removed %d stale go.sum checksum line(s).", removed)
		}
	}
	return true, detail, nil
}

func fixCargoLock(ws *workspace, rel, name, oldVersion, newVersion string) (bool, string, error) {
	state, err := ws.load(rel)
	if err != nil {
		return false, fmt.Sprintf("Could not open %s: %v", rel, err), nil
	}
	lines := strings.Split(string(state.data), "\n")
	var out []string
	block := []string{}
	updatedPackages := 0
	removedChecksums := 0
	flushBlock := func() {
		if len(block) == 0 {
			return
		}
		blockName, blockVersion := "", ""
		for _, line := range block {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "name = ") {
				blockName = strings.Trim(strings.TrimPrefix(trimmed, "name = "), `"`)
			}
			if strings.HasPrefix(trimmed, "version = ") {
				blockVersion = strings.Trim(strings.TrimPrefix(trimmed, "version = "), `"`)
			}
		}
		if blockName == name && blockVersion == oldVersion {
			updatedPackages++
			for _, line := range block {
				trimmed := strings.TrimSpace(line)
				switch {
				case strings.HasPrefix(trimmed, "version = "):
					out = append(out, `version = "`+newVersion+`"`)
				case strings.HasPrefix(trimmed, "checksum = "):
					removedChecksums++
				default:
					out = append(out, line)
				}
			}
		} else {
			out = append(out, block...)
		}
		block = block[:0]
	}
	for _, line := range lines {
		if strings.TrimSpace(line) == "[[package]]" {
			flushBlock()
		}
		block = append(block, line)
	}
	flushBlock()
	if updatedPackages == 0 {
		return false, fmt.Sprintf("Could not find %s %s in %s.", name, oldVersion, rel), nil
	}
	oldRef := `"` + name + " " + oldVersion + `"`
	newRef := `"` + name + " " + newVersion + `"`
	for i := range out {
		out[i] = strings.ReplaceAll(out[i], oldRef, newRef)
	}
	state.data = []byte(strings.Join(out, "\n"))
	ws.markChanged(state)
	detail := fmt.Sprintf("Updated %s %s → %s in %s.", name, oldVersion, newVersion, rel)
	if removedChecksums > 0 {
		detail += " Removed stale checksum metadata so Cargo re-resolves the fixed crate."
	}
	return true, detail, nil
}

func parsePURL(value string) (ecosystem, name, version string) {
	rest := strings.TrimPrefix(value, "pkg:")
	slash := strings.Index(rest, "/")
	if slash <= 0 {
		return "", "", ""
	}
	kind := rest[:slash]
	nameVersion := rest[slash+1:]
	at := strings.LastIndex(nameVersion, "@")
	if at <= 0 {
		return "", "", ""
	}
	rawName := nameVersion[:at]
	if decoded, err := url.PathUnescape(rawName); err == nil {
		rawName = decoded
	}
	version = nameVersion[at+1:]
	switch kind {
	case "npm":
		ecosystem = "npm"
	case "pypi":
		ecosystem = "PyPI"
	case "golang":
		ecosystem = "Go"
	case "cargo":
		ecosystem = "crates.io"
	case "maven":
		ecosystem = "Maven"
	case "nuget":
		ecosystem = "NuGet"
	case "gem":
		ecosystem = "RubyGems"
	case "composer":
		ecosystem = "Packagist"
	case "swift":
		ecosystem = "SwiftURL"
	case "pub":
		ecosystem = "Pub"
	case "hex":
		ecosystem = "Hex"
	}
	return ecosystem, rawName, version
}

func packageNameFromPath(value string) string {
	parts := strings.Split(value, "node_modules/")
	if len(parts) < 2 {
		return ""
	}
	return parts[len(parts)-1]
}

func normalizePyPI(name string) string {
	return strings.ReplaceAll(strings.ReplaceAll(strings.ToLower(name), "_", "-"), ".", "-")
}

func stringValue(values map[string]any, key string) string {
	if values == nil {
		return ""
	}
	value, ok := values[key]
	if !ok {
		return ""
	}
	switch typed := value.(type) {
	case string:
		return typed
	case fmt.Stringer:
		return typed.String()
	default:
		return fmt.Sprint(typed)
	}
}
