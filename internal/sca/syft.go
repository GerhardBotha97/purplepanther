package sca

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
)

type syftDocument struct {
	Artifacts []syftArtifact `json:"artifacts"`
}

type syftArtifact struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Version  string `json:"version"`
	Type     string `json:"type"`
	PURL     string `json:"purl"`
	Licenses []struct {
		Value string `json:"value"`
	} `json:"licenses"`
}

// ParseSyftJSON converts a Syft JSON SBOM document into normalized packages.
func ParseSyftJSON(data []byte, sourceFile string) ([]Package, error) {
	var doc syftDocument
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("decode syft json: %w", err)
	}
	if doc.Artifacts == nil {
		return nil, fmt.Errorf("syft document has no artifacts array")
	}
	out := make([]Package, 0, len(doc.Artifacts))
	seen := map[string]bool{}
	for _, artifact := range doc.Artifacts {
		name := strings.TrimSpace(artifact.Name)
		version := strings.TrimSpace(artifact.Version)
		if name == "" || version == "" {
			continue
		}
		ecosystem := ""
		if artifact.PURL != "" {
			if parsed, err := url.Parse(artifact.PURL); err == nil && parsed.Scheme != "pkg" {
				_ = parsed
			}
		}
		ecosystem = ecosystemFromPURL(artifact.PURL, artifact.Type)
		licenses := make([]string, 0, len(artifact.Licenses))
		for _, item := range artifact.Licenses {
			value := strings.TrimSpace(item.Value)
			if value == "" {
				continue
			}
			duplicate := false
			for _, existing := range licenses {
				if strings.EqualFold(existing, value) {
					duplicate = true
					break
				}
			}
			if !duplicate {
				licenses = append(licenses, value)
			}
		}
		license := strings.Join(licenses, " OR ")
		pkg := Package{
			Ecosystem: ecosystem, Name: name, Version: version,
			PURL: artifact.PURL, License: license, Scope: "runtime",
			SourceFile: sourceFile, Direct: false,
		}
		key := pkg.Ecosystem + "|" + pkg.Name + "|" + pkg.Version
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, pkg)
	}
	return out, nil
}

func ecosystemFromPURL(purl, syftType string) string {
	if strings.HasPrefix(purl, "pkg:") {
		rest := strings.TrimPrefix(purl, "pkg:")
		if index := strings.IndexAny(rest, "/"); index > 0 {
			purlType := strings.ToLower(rest[:index])
			switch purlType {
			case "golang":
				return "Go"
			case "pypi":
				return "PyPI"
			case "cargo":
				return "crates.io"
			case "npm":
				return "npm"
			case "maven":
				return "Maven"
			case "nuget":
				return "NuGet"
			case "gem":
				return "RubyGems"
			case "composer":
				return "Packagist"
			case "swift", "swiftpm":
				return "SwiftURL"
			case "pub":
				return "Pub"
			case "hex":
				return "Hex"
			case "hackage":
				return "Hackage"
			default:
				if purlType != "" {
					return purlType
				}
			}
		}
	}
	return syftType
}
