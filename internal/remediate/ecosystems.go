package remediate

import (
	"bytes"
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
)

// fixPomXML updates a pinned Maven dependency version in pom.xml. It handles
// both literal dependency versions and simple <properties> indirection.
func fixPomXML(ws *workspace, rel, name, oldVersion, newVersion string) (bool, string, error) {
	state, err := ws.load(rel)
	if err != nil {
		return false, fmt.Sprintf("Could not open %s: %v", rel, err), nil
	}
	groupID, artifactID := "", name
	if left, right, ok := strings.Cut(name, ":"); ok {
		groupID, artifactID = left, right
	}
	dependencyPattern := regexp.MustCompile(`(?s)<dependency\b[^>]*>.*?</dependency>`)
	tagValue := func(block, tag string) string {
		pattern := regexp.MustCompile(`(?s)<` + regexp.QuoteMeta(tag) + `\b[^>]*>(.*?)</` + regexp.QuoteMeta(tag) + `>`)
		match := pattern.FindStringSubmatch(block)
		if len(match) != 2 {
			return ""
		}
		return strings.TrimSpace(match[1])
	}
	content := string(state.data)
	updated := 0
	property := ""
	matches := dependencyPattern.FindAllStringIndex(content, -1)
	var out strings.Builder
	last := 0
	for _, loc := range matches {
		block := content[loc[0]:loc[1]]
		blockGroup := tagValue(block, "groupId")
		blockArtifact := tagValue(block, "artifactId")
		if blockArtifact != artifactID || (groupID != "" && blockGroup != groupID) {
			continue
		}
		blockVersion := tagValue(block, "version")
		switch {
		case blockVersion == oldVersion:
			replaced := replaceXMLTagValue(block, "version", oldVersion, newVersion)
			if replaced == block {
				continue
			}
			out.WriteString(content[last:loc[0]])
			out.WriteString(replaced)
			last = loc[1]
			updated++
		case strings.HasPrefix(blockVersion, "${") && strings.HasSuffix(blockVersion, "}"):
			property = strings.TrimSuffix(strings.TrimPrefix(blockVersion, "${"), "}")
		}
	}
	if updated == 0 && property != "" {
		propertiesPattern := regexp.MustCompile(`(?s)<properties\b[^>]*>.*?</properties>`)
		propsLoc := propertiesPattern.FindStringIndex(content)
		if propsLoc != nil {
			propsBlock := content[propsLoc[0]:propsLoc[1]]
			replaced := replaceXMLTagValue(propsBlock, property, oldVersion, newVersion)
			if replaced != propsBlock {
				out.WriteString(content[last:propsLoc[0]])
				out.WriteString(replaced)
				last = propsLoc[1]
				updated++
				state.data = []byte(out.String() + content[last:])
				ws.markChanged(state)
				return true, fmt.Sprintf("Updated Maven property %s %s → %s for %s in %s.", property, oldVersion, newVersion, name, rel), nil
			}
		}
	}
	if updated == 0 {
		return false, fmt.Sprintf("Could not find Maven dependency %s %s in %s.", name, oldVersion, rel), nil
	}
	out.WriteString(content[last:])
	state.data = []byte(out.String())
	ws.markChanged(state)
	return true, fmt.Sprintf("Updated %s %s → %s in %s.", name, oldVersion, newVersion, rel), nil
}

func replaceXMLTagValue(block, tag, oldVersion, newVersion string) string {
	pattern := regexp.MustCompile(`(<` + regexp.QuoteMeta(tag) + `\b[^>]*>\s*)([^<]*?)(\s*</` + regexp.QuoteMeta(tag) + `>)`)
	return pattern.ReplaceAllStringFunc(block, func(match string) string {
		parts := pattern.FindStringSubmatch(match)
		if len(parts) != 4 || strings.TrimSpace(parts[2]) != oldVersion {
			return match
		}
		return parts[1] + newVersion + parts[3]
	})
}

// fixGradleLockfile updates a single dependency pin in gradle.lockfile.
func fixGradleLockfile(ws *workspace, rel, name, oldVersion, newVersion string) (bool, string, error) {
	state, err := ws.load(rel)
	if err != nil {
		return false, fmt.Sprintf("Could not open %s: %v", rel, err), nil
	}
	lines := strings.Split(string(state.data), "\n")
	updated := 0
	for i, line := range lines {
		left, right, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		trimmed := strings.TrimSpace(left)
		parts := strings.Split(trimmed, ":")
		if len(parts) < 3 {
			continue
		}
		version := parts[len(parts)-1]
		module := strings.Join(parts[:len(parts)-1], ":")
		if module != name || version != oldVersion {
			continue
		}
		parts[len(parts)-1] = newVersion
		prefix := left[:len(left)-len(trimmed)]
		lines[i] = prefix + strings.Join(parts, ":") + "=" + right
		updated++
	}
	if updated == 0 {
		return false, fmt.Sprintf("Could not find %s %s in %s.", name, oldVersion, rel), nil
	}
	state.data = []byte(strings.Join(lines, "\n"))
	ws.markChanged(state)
	return true, fmt.Sprintf("Updated %s %s → %s in %s.", name, oldVersion, newVersion, rel), nil
}

// fixNuGetLock updates a resolved package in packages.lock.json and removes the
// stale content hash so NuGet restore re-resolves the fixed version.
func fixNuGetLock(ws *workspace, rel, name, oldVersion, newVersion string) (bool, string, error) {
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
	dependencies, ok := root["dependencies"].(map[string]any)
	if !ok {
		return false, fmt.Sprintf("Could not find NuGet dependencies in %s.", rel), nil
	}
	updated := 0
	for _, frameworkRaw := range dependencies {
		framework, ok := frameworkRaw.(map[string]any)
		if !ok {
			continue
		}
		for packageName, packageRaw := range framework {
			if !strings.EqualFold(strings.TrimSpace(packageName), strings.TrimSpace(name)) {
				continue
			}
			entry, ok := packageRaw.(map[string]any)
			if !ok {
				continue
			}
			resolved, _ := entry["resolved"].(string)
			versionField := "resolved"
			if resolved == "" {
				resolved, _ = entry["version"].(string)
				versionField = "version"
			}
			if resolved != oldVersion {
				continue
			}
			entry[versionField] = newVersion
			delete(entry, "contentHash")
			updated++
		}
	}
	if updated == 0 {
		return false, fmt.Sprintf("Could not find NuGet package %s %s in %s.", name, oldVersion, rel), nil
	}
	encoded, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return false, "", err
	}
	state.data = append(encoded, '\n')
	ws.markChanged(state)
	return true, fmt.Sprintf("Updated %s %s → %s in %s and removed stale contentHash metadata.", name, oldVersion, newVersion, rel), nil
}

// fixGemfileLock updates a locked gem version in Gemfile.lock and drops stale
// CHECKSUMS entries for the old version.
func fixGemfileLock(ws *workspace, rel, name, oldVersion, newVersion string) (bool, string, error) {
	state, err := ws.load(rel)
	if err != nil {
		return false, fmt.Sprintf("Could not open %s: %v", rel, err), nil
	}
	lines := strings.Split(string(state.data), "\n")
	inChecksums := false
	updated := 0
	removedChecksums := 0
	out := make([]string, 0, len(lines))
	specPattern := regexp.MustCompile(`^(\s{4}` + regexp.QuoteMeta(name) + ` \()` + regexp.QuoteMeta(oldVersion) + `(\)\s*)$`)
	checksumPattern := regexp.MustCompile(`^\s+` + regexp.QuoteMeta(name) + ` \(` + regexp.QuoteMeta(oldVersion) + `\)\s+`)
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "CHECKSUMS" {
			inChecksums = true
			out = append(out, line)
			continue
		}
		if inChecksums && trimmed != "" && !strings.HasPrefix(line, " ") {
			inChecksums = false
		}
		if inChecksums && checksumPattern.MatchString(line) {
			removedChecksums++
			continue
		}
		if match := specPattern.FindStringSubmatch(line); len(match) == 3 {
			out = append(out, match[1]+newVersion+match[2])
			updated++
			continue
		}
		out = append(out, line)
	}
	if updated == 0 {
		return false, fmt.Sprintf("Could not find gem %s %s in %s.", name, oldVersion, rel), nil
	}
	state.data = []byte(strings.Join(out, "\n"))
	ws.markChanged(state)
	detail := fmt.Sprintf("Updated %s %s → %s in %s.", name, oldVersion, newVersion, rel)
	if removedChecksums > 0 {
		detail += fmt.Sprintf(" Removed %d stale CHECKSUMS entr%s.", removedChecksums, map[bool]string{true: "y", false: "ies"}[removedChecksums == 1])
	}
	return true, detail, nil
}

// fixComposerLock updates a locked Packagist package version and clears stale
// dist/source metadata so Composer re-resolves the fixed release.
func fixComposerLock(ws *workspace, rel, name, oldVersion, newVersion string) (bool, string, error) {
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
	for _, section := range []string{"packages", "packages-dev"} {
		items, ok := root[section].([]any)
		if !ok {
			continue
		}
		for _, itemRaw := range items {
			item, ok := itemRaw.(map[string]any)
			if !ok {
				continue
			}
			itemName, _ := item["name"].(string)
			itemVersion, _ := item["version"].(string)
			if !strings.EqualFold(itemName, name) || normalizeLockedVersion(itemVersion) != normalizeLockedVersion(oldVersion) {
				continue
			}
			prefix := ""
			if strings.HasPrefix(strings.ToLower(itemVersion), "v") {
				prefix = "v"
			}
			item["version"] = prefix + newVersion
			delete(item, "dist")
			delete(item, "source")
			updated++
		}
	}
	if updated == 0 {
		return false, fmt.Sprintf("Could not find Composer package %s %s in %s.", name, oldVersion, rel), nil
	}
	encoded, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return false, "", err
	}
	state.data = append(encoded, '\n')
	ws.markChanged(state)
	return true, fmt.Sprintf("Updated %s %s → %s in %s and cleared stale dist/source metadata.", name, oldVersion, newVersion, rel), nil
}

// fixPackageResolved updates a Swift Package.resolved pin and clears the old
// revision so SwiftPM re-resolves the fixed tag.
func fixPackageResolved(ws *workspace, rel, name, oldVersion, newVersion string) (bool, string, error) {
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
	pins, _ := root["pins"].([]any)
	container := root
	if len(pins) == 0 {
		if object, ok := root["object"].(map[string]any); ok {
			container = object
			pins, _ = object["pins"].([]any)
		}
	}
	updated := 0
	for _, pinRaw := range pins {
		pin, ok := pinRaw.(map[string]any)
		if !ok {
			continue
		}
		identity, _ := pin["identity"].(string)
		location, _ := pin["location"].(string)
		if identity == "" && location != "" {
			identity = strings.TrimSuffix(filepath.Base(strings.TrimRight(location, "/")), ".git")
		}
		if identity != name {
			continue
		}
		pinState, ok := pin["state"].(map[string]any)
		if !ok {
			continue
		}
		version, _ := pinState["version"].(string)
		if normalizeLockedVersion(version) != normalizeLockedVersion(oldVersion) {
			continue
		}
		pinState["version"] = newVersion
		delete(pinState, "revision")
		updated++
	}
	if updated == 0 {
		return false, fmt.Sprintf("Could not find Swift package %s %s in %s.", name, oldVersion, rel), nil
	}
	encoded, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return false, "", err
	}
	state.data = append(encoded, '\n')
	ws.markChanged(state)
	_ = container
	return true, fmt.Sprintf("Updated %s %s → %s in %s and cleared the stale revision.", name, oldVersion, newVersion, rel), nil
}

// fixPubspecLock updates a locked Dart package version in pubspec.lock and
// removes its stale sha256 content hash.
func fixPubspecLock(ws *workspace, rel, name, oldVersion, newVersion string) (bool, string, error) {
	state, err := ws.load(rel)
	if err != nil {
		return false, fmt.Sprintf("Could not open %s: %v", rel, err), nil
	}
	lines := strings.Split(string(state.data), "\n")
	inPackages := false
	current := ""
	updated := 0
	removedHashes := 0
	out := make([]string, 0, len(lines))
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		indent := len(line) - len(strings.TrimLeft(line, " "))
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			out = append(out, line)
			continue
		}
		if indent == 0 {
			inPackages = trimmed == "packages:"
			current = ""
			out = append(out, line)
			continue
		}
		if !inPackages {
			out = append(out, line)
			continue
		}
		if indent == 2 && strings.HasSuffix(trimmed, ":") {
			current = strings.Trim(strings.TrimSuffix(trimmed, ":"), `"'`)
			out = append(out, line)
			continue
		}
		if current != name {
			out = append(out, line)
			continue
		}
		if indent >= 6 && strings.HasPrefix(trimmed, "sha256:") {
			removedHashes++
			continue
		}
		if indent == 4 && strings.HasPrefix(trimmed, "version:") {
			value := strings.TrimSpace(strings.TrimPrefix(trimmed, "version:"))
			unquoted := strings.Trim(value, `"'`)
			if unquoted == oldVersion {
				line = strings.Replace(line, value, `"`+newVersion+`"`, 1)
				updated++
			}
		}
		out = append(out, line)
	}
	if updated == 0 {
		return false, fmt.Sprintf("Could not find Dart package %s %s in %s.", name, oldVersion, rel), nil
	}
	state.data = []byte(strings.Join(out, "\n"))
	ws.markChanged(state)
	detail := fmt.Sprintf("Updated %s %s → %s in %s.", name, oldVersion, newVersion, rel)
	if removedHashes > 0 {
		detail += " Removed stale sha256 metadata."
	}
	return true, detail, nil
}

var mixLockEntryPattern = regexp.MustCompile(`^(\s*"([^"]+)"\s*:\s*\{:hex,\s*:([A-Za-z0-9_]+),\s*")([^"]*)(",\s*")([^"]*)(".*)$`)
var mixHexHashPattern = regexp.MustCompile(`("hexpm"\s*,\s*")[^"]*(")`)

// fixMixLock updates a locked Hex package version in mix.lock and clears stale
// checksum fields so Mix resolves the fixed package release.
func fixMixLock(ws *workspace, rel, name, oldVersion, newVersion string) (bool, string, error) {
	state, err := ws.load(rel)
	if err != nil {
		return false, fmt.Sprintf("Could not open %s: %v", rel, err), nil
	}
	lines := strings.Split(string(state.data), "\n")
	updated := 0
	for i, line := range lines {
		match := mixLockEntryPattern.FindStringSubmatch(line)
		if len(match) != 8 {
			continue
		}
		keyName, atomName := match[2], match[3]
		if keyName != name && atomName != name {
			continue
		}
		if match[4] != oldVersion {
			continue
		}
		rest := mixHexHashPattern.ReplaceAllString(match[7], `${1}${2}`)
		lines[i] = match[1] + newVersion + match[5] + "" + rest
		// Clear the trailing hex archive hash when it is present.
		lines[i] = clearTrailingMixHash(lines[i])
		updated++
	}
	if updated == 0 {
		return false, fmt.Sprintf("Could not find Hex package %s %s in %s.", name, oldVersion, rel), nil
	}
	state.data = []byte(strings.Join(lines, "\n"))
	ws.markChanged(state)
	return true, fmt.Sprintf("Updated %s %s → %s in %s and cleared stale checksum metadata.", name, oldVersion, newVersion, rel), nil
}

func clearTrailingMixHash(line string) string {
	// Hex entries end with `"hexpm", "<hash>"},` (sometimes with trailing
	// comment/whitespace). Replace only that final quoted hash.
	index := strings.LastIndex(line, `"hexpm"`)
	if index < 0 {
		return line
	}
	rest := line[index+len(`"hexpm"`):]
	comma := strings.Index(rest, ",")
	if comma < 0 {
		return line
	}
	afterComma := rest[comma+1:]
	openQuote := strings.Index(afterComma, `"`)
	if openQuote < 0 {
		return line
	}
	closeQuote := strings.Index(afterComma[openQuote+1:], `"`)
	if closeQuote < 0 {
		return line
	}
	closeQuote += openQuote + 1
	return line[:index+len(`"hexpm"`)] + rest[:comma+1] + afterComma[:openQuote+1] + afterComma[closeQuote:]
}

func normalizeLockedVersion(value string) string {
	return strings.TrimPrefix(strings.TrimSpace(value), "v")
}
