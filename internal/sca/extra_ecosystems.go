package sca

import (
	"bufio"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"os"
	"path"
	"regexp"
	"strings"
)

type mavenProperties map[string]string

func (p *mavenProperties) UnmarshalXML(decoder *xml.Decoder, start xml.StartElement) error {
	*p = map[string]string{}
	for {
		token, err := decoder.Token()
		if err != nil {
			return err
		}
		switch item := token.(type) {
		case xml.StartElement:
			var value string
			if err := decoder.DecodeElement(&value, &item); err != nil {
				return err
			}
			(*p)[item.Name.Local] = strings.TrimSpace(value)
		case xml.EndElement:
			if item.Name == start.Name {
				return nil
			}
		}
	}
}

type pomDependency struct {
	GroupID    string `xml:"groupId"`
	ArtifactID string `xml:"artifactId"`
	Version    string `xml:"version"`
	Scope      string `xml:"scope"`
	Optional   string `xml:"optional"`
}

func parsePomXML(filePath string) ([]Package, []string, error) {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return nil, nil, err
	}
	var document struct {
		Parent struct {
			GroupID    string `xml:"groupId"`
			ArtifactID string `xml:"artifactId"`
			Version    string `xml:"version"`
		} `xml:"parent"`
		Properties   mavenProperties `xml:"properties"`
		Dependencies []pomDependency `xml:"dependencies>dependency"`
	}
	if err := xml.Unmarshal(data, &document); err != nil {
		return nil, nil, fmt.Errorf("parse pom.xml: %w", err)
	}
	properties := map[string]string{}
	for key, value := range document.Properties {
		properties[key] = value
	}
	if document.Parent.Version != "" {
		properties["project.version"] = document.Parent.Version
		properties["project.parent.version"] = document.Parent.Version
	}
	if document.Parent.GroupID != "" {
		properties["project.groupId"] = document.Parent.GroupID
	}
	resolve := func(value string) (string, bool) {
		value = strings.TrimSpace(value)
		for pass := 0; pass < 3; pass++ {
			start := strings.Index(value, "${")
			if start < 0 {
				break
			}
			end := strings.Index(value[start+2:], "}")
			if end < 0 {
				break
			}
			key := value[start+2 : start+2+end]
			replacement, ok := properties[key]
			if !ok {
				return value, false
			}
			value = value[:start] + replacement + value[start+2+end+1:]
		}
		return value, !strings.Contains(value, "${")
	}
	var packages []Package
	var limitations []string
	for _, dependency := range document.Dependencies {
		groupID, okGroup := resolve(dependency.GroupID)
		artifactID, okArtifact := resolve(dependency.ArtifactID)
		version, okVersion := resolve(dependency.Version)
		if !okGroup || !okArtifact || groupID == "" || artifactID == "" {
			limitations = append(limitations, "Maven dependency has unresolved groupId/artifactId")
			continue
		}
		name := groupID + ":" + artifactID
		if version == "" || !okVersion || strings.ContainsAny(version, "[](),") {
			limitations = append(limitations, "Maven dependency "+name+" is not pinned to an explicit version")
			continue
		}
		scope := "production"
		switch strings.ToLower(strings.TrimSpace(dependency.Scope)) {
		case "test":
			scope = "development"
		}
		packages = append(packages, Package{
			Ecosystem:  "Maven",
			Name:       name,
			Version:    version,
			PURL:       purlForPackage("Maven", name, version),
			Scope:      scope,
			SourceFile: "pom.xml",
			Direct:     true,
		})
	}
	return packages, limitations, nil
}

func parseGradleLockfile(filePath string) ([]Package, []string, error) {
	file, err := os.Open(filePath)
	if err != nil {
		return nil, nil, err
	}
	defer file.Close()
	var packages []Package
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "empty=") {
			continue
		}
		left, _, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		parts := strings.Split(strings.TrimSpace(left), ":")
		if len(parts) < 3 {
			continue
		}
		version := parts[len(parts)-1]
		name := strings.Join(parts[:len(parts)-1], ":")
		if name == "" || version == "" {
			continue
		}
		packages = append(packages, Package{
			Ecosystem:  "Maven",
			Name:       name,
			Version:    version,
			PURL:       purlForPackage("Maven", name, version),
			Scope:      "production",
			SourceFile: "gradle.lockfile",
		})
	}
	if err := scanner.Err(); err != nil {
		return nil, nil, err
	}
	return packages, nil, nil
}

func parsePackageResolved(filePath string) ([]Package, []string, error) {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return nil, nil, err
	}
	type pin struct {
		Identity string `json:"identity"`
		Location string `json:"location"`
		State    struct {
			Version  string `json:"version"`
			Revision string `json:"revision"`
		} `json:"state"`
	}
	var v2 struct {
		Version int   `json:"version"`
		Pins    []pin `json:"pins"`
	}
	var v1 struct {
		Object struct {
			Pins []pin `json:"pins"`
		} `json:"object"`
	}
	pins := []pin{}
	if err := json.Unmarshal(data, &v2); err == nil && len(v2.Pins) > 0 {
		pins = v2.Pins
	} else if err := json.Unmarshal(data, &v1); err == nil {
		pins = v1.Object.Pins
	} else if err != nil {
		return nil, nil, fmt.Errorf("parse Package.resolved: %w", err)
	}
	var packages []Package
	var limitations []string
	for _, item := range pins {
		name := strings.TrimSpace(item.Identity)
		if name == "" && item.Location != "" {
			name = path.Base(strings.TrimSuffix(strings.TrimRight(item.Location, "/"), ".git"))
		}
		version := strings.TrimSpace(item.State.Version)
		if name == "" {
			continue
		}
		if version == "" {
			limitations = append(limitations, "Swift package "+name+" is not pinned to a version")
			continue
		}
		packages = append(packages, Package{
			Ecosystem:  "SwiftURL",
			Name:       name,
			Version:    version,
			PURL:       purlForPackage("SwiftURL", name, version),
			Scope:      "production",
			SourceFile: "Package.resolved",
		})
	}
	return packages, limitations, nil
}

func parsePubspecLock(filePath string) ([]Package, []string, error) {
	file, err := os.Open(filePath)
	if err != nil {
		return nil, nil, err
	}
	defer file.Close()
	var packages []Package
	var limitations []string
	inPackages := false
	var current *Package
	flush := func() {
		if current == nil {
			return
		}
		if current.Name != "" && current.Version != "" {
			current.PURL = purlForPackage("Pub", current.Name, current.Version)
			packages = append(packages, *current)
		} else if current.Name != "" {
			limitations = append(limitations, "Dart package "+current.Name+" has no resolved version")
		}
		current = nil
	}
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := scanner.Text()
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " "))
		if indent == 0 {
			flush()
			inPackages = trimmed == "packages:"
			continue
		}
		if !inPackages {
			continue
		}
		if indent == 2 && strings.HasSuffix(trimmed, ":") {
			flush()
			name := strings.TrimSuffix(trimmed, ":")
			current = &Package{Ecosystem: "Pub", Name: strings.Trim(name, `"'`), Scope: "production", SourceFile: "pubspec.lock"}
			continue
		}
		if current == nil {
			continue
		}
		key, value, ok := strings.Cut(trimmed, ":")
		if !ok {
			continue
		}
		value = strings.Trim(strings.TrimSpace(value), `"'`)
		switch strings.TrimSpace(key) {
		case "version":
			current.Version = value
		case "dependency":
			if strings.Contains(value, "dev") {
				current.Scope = "development"
			}
			if strings.Contains(value, "direct") {
				current.Direct = true
			}
		}
	}
	flush()
	if err := scanner.Err(); err != nil {
		return nil, nil, err
	}
	return packages, limitations, nil
}

var mixLockPattern = regexp.MustCompile(`^\s*"([^"]+)"\s*:\s*\{:(hex|git),\s*:([^,]+),\s*"([^"]+)"`)

func parseMixLock(filePath string) ([]Package, []string, error) {
	file, err := os.Open(filePath)
	if err != nil {
		return nil, nil, err
	}
	defer file.Close()
	var packages []Package
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		match := mixLockPattern.FindStringSubmatch(scanner.Text())
		if len(match) != 5 || match[2] != "hex" {
			continue
		}
		name := strings.TrimSpace(match[3])
		version := strings.TrimSpace(match[4])
		if name == "" || version == "" {
			continue
		}
		packages = append(packages, Package{
			Ecosystem:  "Hex",
			Name:       name,
			Version:    version,
			PURL:       purlForPackage("Hex", name, version),
			Scope:      "production",
			SourceFile: "mix.lock",
		})
	}
	if err := scanner.Err(); err != nil {
		return nil, nil, err
	}
	return packages, nil, nil
}

func purlForPackage(ecosystem, name, version string) string {
	ecosystem = OSVEcosystem(ecosystem)
	name = strings.TrimSpace(name)
	version = strings.TrimSpace(version)
	if name == "" || version == "" {
		return ""
	}
	switch ecosystem {
	case "npm":
		return purl("npm", name, version)
	case "PyPI":
		return purl("pypi", normalizePyPI(name), version)
	case "Go":
		return purl("golang", name, version)
	case "crates.io":
		return purl("cargo", name, version)
	case "Maven":
		group, artifact := "", name
		if left, right, ok := strings.Cut(name, ":"); ok {
			group, artifact = left, right
		}
		if group != "" {
			return "pkg:maven/" + urlPathEscape(group) + "/" + urlPathEscape(artifact) + "@" + urlPathEscape(version)
		}
		return "pkg:maven/" + urlPathEscape(artifact) + "@" + urlPathEscape(version)
	case "NuGet":
		return purl("nuget", name, version)
	case "RubyGems":
		return purl("gem", name, version)
	case "Packagist":
		return purl("composer", name, version)
	case "Pub":
		return purl("pub", name, version)
	case "SwiftURL":
		return purl("swift", name, version)
	case "Hex":
		return purl("hex", name, version)
	case "Hackage":
		return purl("hackage", name, version)
	default:
		return ""
	}
}
