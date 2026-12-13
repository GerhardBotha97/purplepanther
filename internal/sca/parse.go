package sca

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

var requirementPattern = regexp.MustCompile(`^([A-Za-z0-9_.-]+)\s*==\s*([A-Za-z0-9_.+-]+)`)

// Analyze detects supported dependency files under root and returns one
// normalized inventory. Unsupported or unpinned inputs become limitations.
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

	if fileExists(root, "package-lock.json") {
		pkgs, limitations, err := parseNPMLock(filepath.Join(root, "package-lock.json"))
		if err != nil {
			return Inventory{}, err
		}
		for _, pkg := range pkgs {
			add(pkg)
		}
		inventory.Files = append(inventory.Files, "package-lock.json")
		inventory.Limitations = append(inventory.Limitations, limitations...)
	}
	if fileExists(root, "requirements.txt") {
		pkgs, limitations, err := parseRequirements(filepath.Join(root, "requirements.txt"))
		if err != nil {
			return Inventory{}, err
		}
		for _, pkg := range pkgs {
			add(pkg)
		}
		inventory.Files = append(inventory.Files, "requirements.txt")
		inventory.Limitations = append(inventory.Limitations, limitations...)
	}
	if fileExists(root, "go.mod") {
		pkgs, err := parseGoMod(filepath.Join(root, "go.mod"))
		if err != nil {
			return Inventory{}, err
		}
		for _, pkg := range pkgs {
			add(pkg)
		}
		inventory.Files = append(inventory.Files, "go.mod")
	}
	if fileExists(root, "Cargo.lock") {
		pkgs, err := parseCargoLock(filepath.Join(root, "Cargo.lock"))
		if err != nil {
			return Inventory{}, err
		}
		for _, pkg := range pkgs {
			add(pkg)
		}
		inventory.Files = append(inventory.Files, "Cargo.lock")
	}
	if fileExists(root, "licenses.json") {
		licenses, err := loadLicenses(filepath.Join(root, "licenses.json"))
		if err == nil {
			for i := range inventory.Packages {
				pkg := &inventory.Packages[i]
				if pkg.License == "" {
					pkg.License = licenses[pkg.Name+"@"+pkg.Version]
				}
			}
		}
	}

	sort.SliceStable(inventory.Packages, func(i, j int) bool {
		a, b := inventory.Packages[i], inventory.Packages[j]
		if a.Ecosystem != b.Ecosystem {
			return a.Ecosystem < b.Ecosystem
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return a.Version < b.Version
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
		Packages map[string]string `json:"packages"`
	}
	if err := json.Unmarshal(data, &decoded); err != nil {
		return nil, err
	}
	return decoded.Packages, nil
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
	default:
		return ""
	}
}

func fileExists(root, name string) bool {
	info, err := os.Stat(filepath.Join(root, name))
	return err == nil && !info.IsDir()
}
