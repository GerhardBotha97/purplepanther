package sca

import (
	"bufio"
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

var requirementPattern = regexp.MustCompile(`^([A-Za-z0-9_.-]+)\s*==\s*([A-Za-z0-9_.+-]+)`)

var skipInventoryDirs = map[string]bool{
	".git": true, "node_modules": true, "vendor": true, "target": true,
	"build": true, "dist": true, ".next": true, ".venv": true, "venv": true,
	"__pycache__": true, ".terraform": true, ".gradle": true, "Pods": true,
}

// Analyze detects supported dependency files under root and returns one
// normalized inventory. Manifests may live in nested projects/monorepos.
// Unsupported or unpinned inputs become limitations.
func Analyze(root string) (Inventory, error) {
	info, err := os.Stat(root)
	if err != nil {
		return Inventory{}, fmt.Errorf("stat inventory root: %w", err)
	}
	if !info.IsDir() {
		return Inventory{}, fmt.Errorf("inventory root is not a directory")
	}

	var inventory Inventory
	seen := map[string]int{}
	add := func(pkg Package) {
		key := pkg.Ecosystem + "|" + pkg.Name + "|" + pkg.Version + "|" + pkg.SourceFile
		if existing, ok := seen[key]; ok {
			if pkg.Direct && !inventory.Packages[existing].Direct {
				inventory.Packages[existing].Direct = true
			}
			if inventory.Packages[existing].License == "" {
				inventory.Packages[existing].License = pkg.License
			}
			return
		}
		seen[key] = len(inventory.Packages)
		inventory.Packages = append(inventory.Packages, pkg)
	}

	err = filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if entry.IsDir() {
			if path != root && skipInventoryDirs[entry.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return nil
		}
		rel = filepath.ToSlash(rel)
		var packages []Package
		var limitations []string
		switch entry.Name() {
		case "package-lock.json":
			packages, limitations, err = parseNPMLock(path)
		case "requirements.txt":
			packages, limitations, err = parseRequirements(path)
		case "go.mod":
			packages, err = parseGoMod(path)
		case "Cargo.lock":
			packages, err = parseCargoLock(path)
		case "Pipfile.lock":
			packages, err = parsePipfileLock(path)
		case "pyproject.toml":
			packages, limitations, err = parsePyProject(path)
		case "yarn.lock":
			packages, err = parseYarnLock(path)
		case "packages.lock.json":
			packages, err = parseNuGetLock(path)
		case "Gemfile.lock":
			packages, err = parseGemfileLock(path)
		case "composer.lock":
			packages, err = parseComposerLock(path)
		case "pom.xml":
			packages, limitations, err = parsePomXML(path)
		case "gradle.lockfile":
			packages, limitations, err = parseGradleLockfile(path)
		case "Package.resolved":
			packages, limitations, err = parsePackageResolved(path)
		case "pubspec.lock":
			packages, limitations, err = parsePubspecLock(path)
		case "mix.lock":
			packages, limitations, err = parseMixLock(path)
		default:
			return nil
		}
		if err != nil {
			return err
		}
		for _, pkg := range packages {
			pkg.SourceFile = rel
			add(pkg)
		}
		inventory.Files = append(inventory.Files, rel)
		for _, limitation := range limitations {
			inventory.Limitations = append(inventory.Limitations, rel+": "+limitation)
		}
		return nil
	})
	if err != nil {
		return Inventory{}, err
	}

	if fileExists(root, "licenses.json") {
		licenses, err := loadLicenses(filepath.Join(root, "licenses.json"))
		if err == nil {
			for i := range inventory.Packages {
				pkg := &inventory.Packages[i]
				if pkg.License != "" {
					continue
				}
				for _, key := range licenseLookupKeys(*pkg) {
					if license := licenses[key]; license != "" {
						pkg.License = license
						break
					}
				}
			}
		}
	}
	sort.Strings(inventory.Files)

	sort.SliceStable(inventory.Packages, func(i, j int) bool {
		a, b := inventory.Packages[i], inventory.Packages[j]
		if a.Ecosystem != b.Ecosystem {
			return a.Ecosystem < b.Ecosystem
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		if a.Version != b.Version {
			return a.Version < b.Version
		}
		return a.SourceFile < b.SourceFile
	})
	if inventory.Packages == nil {
		inventory.Packages = []Package{}
	}
	return inventory, nil
}

func parseNPMLock(path string) ([]Package, []string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, fmt.Errorf("read package-lock: %w", err)
	}
	var lock struct {
		Packages map[string]struct {
			Name    string `json:"name"`
			Version string `json:"version"`
			License string `json:"license"`
			Dev     bool   `json:"dev"`
			Link    bool   `json:"link"`
		} `json:"packages"`
		Dependencies map[string]struct {
			Version string `json:"version"`
			Dev     bool   `json:"dev"`
			License string `json:"license"`
		} `json:"dependencies"`
	}
	if err := json.Unmarshal(data, &lock); err != nil {
		return nil, nil, fmt.Errorf("decode package-lock: %w", err)
	}

	var out []Package
	var limitations []string
	for key, item := range lock.Packages {
		if key == "" || item.Link || item.Version == "" {
			continue
		}
		name := item.Name
		if name == "" {
			name = packageNameFromPath(key)
		}
		if name == "" {
			continue
		}
		scope := "production"
		if item.Dev {
			scope = "development"
		}
		out = append(out, Package{
			Ecosystem:  "npm",
			Name:       name,
			Version:    item.Version,
			PURL:       purl("npm", name, item.Version),
			License:    item.License,
			Scope:      scope,
			SourceFile: "package-lock.json",
			Direct:     key == "node_modules/"+name,
		})
	}
	if len(out) == 0 {
		for name, item := range lock.Dependencies {
			if item.Version == "" {
				continue
			}
			scope := "production"
			if item.Dev {
				scope = "development"
			}
			out = append(out, Package{
				Ecosystem:  "npm",
				Name:       name,
				Version:    item.Version,
				PURL:       purl("npm", name, item.Version),
				License:    item.License,
				Scope:      scope,
				SourceFile: "package-lock.json",
				Direct:     true,
			})
		}
	}
	if len(out) == 0 {
		limitations = append(limitations, "package-lock.json did not contain resolved packages")
	}
	return out, limitations, nil
}

func parseRequirements(path string) ([]Package, []string, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, nil, fmt.Errorf("open requirements.txt: %w", err)
	}
	defer file.Close()

	var out []Package
	var limitations []string
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "-") || strings.Contains(line, "://") {
			continue
		}
		match := requirementPattern.FindStringSubmatch(line)
		if len(match) != 3 {
			name := strings.Fields(line)
			if len(name) > 0 {
				limitations = append(limitations, "unpinned or unsupported Python requirement: "+name[0])
			}
			continue
		}
		name := normalizePyPI(match[1])
		version := match[2]
		out = append(out, Package{
			Ecosystem:  "PyPI",
			Name:       name,
			Version:    version,
			PURL:       purl("pypi", name, version),
			Scope:      "production",
			SourceFile: "requirements.txt",
			Direct:     true,
		})
	}
	if err := scanner.Err(); err != nil {
		return nil, nil, fmt.Errorf("read requirements.txt: %w", err)
	}
	return out, limitations, nil
}

func parseGoMod(path string) ([]Package, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open go.mod: %w", err)
	}
	defer file.Close()

	var out []Package
	inRequire := false
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "//") {
			continue
		}
		if strings.HasPrefix(line, "require (") {
			inRequire = true
			continue
		}
		if inRequire && line == ")" {
			inRequire = false
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "require" {
			fields = fields[1:]
		} else if !inRequire {
			continue
		}
		if len(fields) < 2 || !strings.HasPrefix(fields[1], "v") {
			continue
		}
		indirect := strings.Contains(line, "// indirect")
		out = append(out, Package{
			Ecosystem:  "Go",
			Name:       fields[0],
			Version:    fields[1],
			PURL:       purl("golang", fields[0], fields[1]),
			Scope:      "production",
			SourceFile: "go.mod",
			Direct:     !indirect,
		})
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read go.mod: %w", err)
	}
	return out, nil
}

func parseCargoLock(path string) ([]Package, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open Cargo.lock: %w", err)
	}
	defer file.Close()

	var out []Package
	var name, version, license string
	flush := func() {
		if name != "" && version != "" {
			out = append(out, Package{
				Ecosystem:  "crates.io",
				Name:       name,
				Version:    version,
				PURL:       purl("cargo", name, version),
				License:    license,
				Scope:      "production",
				SourceFile: "Cargo.lock",
			})
		}
		name, version, license = "", "", ""
	}

	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "[[package]]" {
			flush()
			continue
		}
		if strings.HasPrefix(line, "name = ") {
			name = strings.Trim(strings.TrimPrefix(line, "name = "), `"`)
		}
		if strings.HasPrefix(line, "version = ") {
			version = strings.Trim(strings.TrimPrefix(line, "version = "), `"`)
		}
		if strings.HasPrefix(line, "license = ") {
			license = strings.Trim(strings.TrimPrefix(line, "license = "), `"`)
		}
	}
	flush()
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read Cargo.lock: %w", err)
	}
	return out, nil
}

func loadLicenses(path string) (map[string]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var decoded struct {
		Packages map[string]json.RawMessage `json:"packages"`
	}
	if err := json.Unmarshal(data, &decoded); err != nil {
		return nil, err
	}
	out := make(map[string]string, len(decoded.Packages))
	for key, raw := range decoded.Packages {
		var value string
		if err := json.Unmarshal(raw, &value); err == nil {
			if strings.TrimSpace(value) != "" {
				out[key] = strings.TrimSpace(value)
			}
			continue
		}
		var object struct {
			License string `json:"license"`
			SPDX    string `json:"spdx"`
			Value   string `json:"value"`
		}
		if err := json.Unmarshal(raw, &object); err == nil {
			value = firstNonEmptyString(object.License, object.SPDX, object.Value)
			if value != "" {
				out[key] = value
			}
		}
	}
	return out, nil
}

func licenseLookupKeys(pkg Package) []string {
	keys := []string{
		pkg.Name + "@" + pkg.Version,
		pkg.Ecosystem + "|" + pkg.Name + "@" + pkg.Version,
		strings.ToLower(pkg.Ecosystem + "|" + pkg.Name + "@" + pkg.Version),
	}
	if pkg.PURL != "" {
		keys = append(keys, pkg.PURL)
	}
	return keys
}

func firstNonEmptyString(values ...string) string {
	for _, value := range values {
		if trimmed := strings.TrimSpace(value); trimmed != "" {
			return trimmed
		}
	}
	return ""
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

func purl(ecosystem, name, version string) string {
	switch ecosystem {
	case "npm":
		return "pkg:npm/" + url.PathEscape(name) + "@" + version
	case "pypi":
		return "pkg:pypi/" + url.PathEscape(name) + "@" + version
	case "golang":
		return "pkg:golang/" + url.PathEscape(name) + "@" + version
	case "cargo":
		return "pkg:cargo/" + url.PathEscape(name) + "@" + version
	case "nuget":
		return "pkg:nuget/" + url.PathEscape(name) + "@" + urlPathEscape(version)
	case "gem":
		return "pkg:gem/" + url.PathEscape(name) + "@" + urlPathEscape(version)
	case "composer":
		return "pkg:composer/" + url.PathEscape(name) + "@" + urlPathEscape(version)
	case "pub":
		return "pkg:pub/" + url.PathEscape(name) + "@" + urlPathEscape(version)
	case "swift":
		return "pkg:swift/" + url.PathEscape(name) + "@" + urlPathEscape(version)
	case "hex":
		return "pkg:hex/" + url.PathEscape(name) + "@" + urlPathEscape(version)
	case "hackage":
		return "pkg:hackage/" + url.PathEscape(name) + "@" + urlPathEscape(version)
	default:
		return ""
	}
}

func urlPathEscape(value string) string {
	return url.PathEscape(value)
}

func fileExists(root, name string) bool {
	info, err := os.Stat(filepath.Join(root, name))
	return err == nil && !info.IsDir()
}
