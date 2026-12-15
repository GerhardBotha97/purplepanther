package sca

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

func parsePipfileLock(path string) ([]Package, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var doc struct {
		Default map[string]struct {
			Version string `json:"version"`
		} `json:"default"`
		Develop map[string]struct {
			Version string `json:"version"`
		} `json:"develop"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	var out []Package
	for section, deps := range map[string]map[string]struct {
		Version string `json:"version"`
	}{"runtime": doc.Default, "development": doc.Develop} {
		for name, dep := range deps {
			version := strings.TrimLeft(strings.TrimSpace(dep.Version), "=")
			if name == "" || version == "" {
				continue
			}
			out = append(out, Package{Ecosystem: "PyPI", Name: strings.ToLower(name), Version: version, PURL: purl("pypi", strings.ToLower(name), version), Scope: section, SourceFile: filepath.Base(path)})
		}
	}
	return out, nil
}

var rePyProjectPin = regexp.MustCompile(`^([A-Za-z0-9_.\-]+)\s*==\s*([^;\s]+)`)

func parsePyProject(path string) ([]Package, []string, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	defer file.Close()
	var out []Package
	var limitations []string
	inPoetry := false
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if strings.HasPrefix(line, "[") {
			inPoetry = line == "[tool.poetry.dependencies]"
			continue
		}
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if inPoetry {
			if strings.HasPrefix(line, "python ") || strings.HasPrefix(line, "python=") {
				continue
			}
			if key, value, ok := strings.Cut(line, "="); ok {
				name := strings.ToLower(strings.TrimSpace(key))
				version := strings.TrimSpace(value)
				version = strings.Trim(version, `"'`)
				if strings.HasPrefix(version, "{") {
					if idx := strings.Index(version, "version"); idx >= 0 {
						rest := version[idx:]
						if parts := strings.SplitN(rest, `"`, 3); len(parts) >= 3 {
							version = parts[1]
						} else if parts := strings.SplitN(rest, "'", 3); len(parts) >= 3 {
							version = parts[1]
						}
					}
				}
				clean := strings.TrimLeft(version, "^~= ")
				if name != "" && clean != "" && !strings.ContainsAny(clean, "*<>") {
					out = append(out, Package{Ecosystem: "PyPI", Name: name, Version: clean, PURL: purl("pypi", name, clean), Scope: "production", SourceFile: filepath.Base(path)})
				} else if name != "" {
					limitations = append(limitations, name+" is not pinned to an exact version")
				}
			}
			continue
		}
		if match := rePyProjectPin.FindStringSubmatch(strings.Trim(line, `",[] `)); len(match) == 3 {
			name := strings.ToLower(match[1])
			out = append(out, Package{Ecosystem: "PyPI", Name: name, Version: match[2], PURL: purl("pypi", name, match[2]), Scope: "production", SourceFile: filepath.Base(path)})
		}
	}
	return out, limitations, scanner.Err()
}

func parseYarnLock(path string) ([]Package, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	var out []Package
	header := ""
	version := ""
	flush := func() {
		if header != "" && version != "" {
			name := header
			if idx := strings.LastIndex(name, "@"); idx > 0 {
				name = name[:idx]
			}
			name = strings.Trim(strings.TrimPrefix(name, `"`), `"`)
			if name != "" {
				out = append(out, Package{Ecosystem: "npm", Name: name, Version: version, PURL: purl("npm", name, version), Scope: "production", SourceFile: filepath.Base(path)})
			}
		}
		header, version = "", ""
	}
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			flush()
			continue
		}
		if !strings.HasPrefix(line, " ") && strings.HasSuffix(strings.TrimSpace(line), ":") {
			flush()
			header = strings.TrimSuffix(strings.TrimSpace(line), ":")
			if strings.HasPrefix(header, "\"") {
				if idx := strings.Index(header[1:], "\""); idx >= 0 {
					header = header[:idx+1]
				}
			}
			continue
		}
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "version ") {
			version = strings.Trim(strings.TrimSpace(strings.TrimPrefix(trimmed, "version ")), `"`)
		}
	}
	flush()
	return out, scanner.Err()
}

func parseNuGetLock(path string) ([]Package, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var doc struct {
		Dependencies map[string]map[string]struct {
			Type     string `json:"type"`
			Resolved string `json:"resolved"`
		} `json:"dependencies"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	var out []Package
	for _, deps := range doc.Dependencies {
		for name, dep := range deps {
			if name == "" || dep.Resolved == "" {
				continue
			}
			out = append(out, Package{Ecosystem: "NuGet", Name: name, Version: dep.Resolved, PURL: purl("nuget", name, dep.Resolved), Scope: "production", SourceFile: filepath.Base(path)})
		}
	}
	return out, nil
}

func parseGemfileLock(path string) ([]Package, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	var out []Package
	inSpecs := false
	re := regexp.MustCompile(`^    ([A-Za-z0-9_.\-]+) \(([^)]+)\)`)
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := scanner.Text()
		if strings.TrimSpace(line) == "specs:" {
			inSpecs = true
			continue
		}
		if inSpecs && !strings.HasPrefix(line, "    ") {
			inSpecs = false
		}
		if !inSpecs {
			continue
		}
		if match := re.FindStringSubmatch(line); len(match) == 3 {
			out = append(out, Package{Ecosystem: "RubyGems", Name: match[1], Version: match[2], PURL: purl("gem", match[1], match[2]), Scope: "production", SourceFile: filepath.Base(path)})
		}
	}
	return out, scanner.Err()
}

func parseComposerLock(path string) ([]Package, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var doc struct {
		Packages []struct {
			Name, Version string
			License       []string
		} `json:"packages"`
		PackagesDev []struct {
			Name, Version string
			License       []string
		} `json:"packages-dev"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	convert := func(items []struct {
		Name, Version string
		License       []string
	}, scope string) []Package {
		var out []Package
		for _, item := range items {
			version := strings.TrimPrefix(item.Version, "v")
			if item.Name == "" || version == "" {
				continue
			}
			license := ""
			if len(item.License) > 0 {
				license = strings.Join(item.License, " OR ")
			}
			out = append(out, Package{Ecosystem: "Packagist", Name: item.Name, Version: version, PURL: purl("composer", item.Name, version), License: license, Scope: scope, SourceFile: filepath.Base(path)})
		}
		return out
	}
	out := convert(doc.Packages, "production")
	out = append(out, convert(doc.PackagesDev, "development")...)
	return out, nil
}
