package sca

import (
	"encoding/json"
	"fmt"
	"path"
	"strings"

	"github.com/purplepanther/purplepanther/internal/scanner"
)

// OSVScannerResult is normalized OSV-Scanner source-scan output.
type OSVScannerResult struct {
	Findings    []OSVScannerFinding
	Packages    []Package
	Files       []string
	Limitations []string
}

// OSVScannerFinding is one vulnerability match from OSV-Scanner.
type OSVScannerFinding struct {
	ID           string
	Summary      string
	Details      string
	Aliases      []string
	Severity     string
	Package      Package
	FixedVersion string
	SourceFile   string
}

// OSVScannerNoPackagesWarning reports whether stderr indicates OSV-Scanner
// found no supported package sources.
func OSVScannerNoPackagesWarning(stderr string) bool {
	return strings.Contains(strings.ToLower(stderr), "no package sources found")
}

// OSVScannerStderrLimitations extracts bounded, safe coverage limitations from
// OSV-Scanner stderr output.
func OSVScannerStderrLimitations(stderr string, findings int) []string {
	limitations := []string{}
	seen := map[string]bool{}
	add := func(value string) {
		value = strings.TrimSpace(value)
		if value == "" || seen[value] {
			return
		}
		if len(value) > 500 {
			value = value[:500] + "..."
		}
		seen[value] = true
		limitations = append(limitations, value)
	}
	if findings == 0 && OSVScannerNoPackagesWarning(stderr) {
		add("osv-scanner found no supported package sources")
	}
	for _, line := range strings.Split(stderr, "\n") {
		line = strings.TrimSpace(line)
		if strings.Contains(strings.ToLower(line), "error during extraction") {
			add(line)
		}
	}
	return limitations
}

// ParseOSVScannerJSON parses `osv-scanner scan source --format json` output
// into normalized findings/packages. workspaceRoot is stripped from source
// paths so host paths never leak into normalized results.
func ParseOSVScannerJSON(data []byte, workspaceRoot string) (OSVScannerResult, error) {
	var document struct {
		Results []struct {
			Source struct {
				Path string `json:"path"`
				Type string `json:"type"`
			} `json:"source"`
			Packages []struct {
				Package struct {
					Name      string `json:"name"`
					Version   string `json:"version"`
					Ecosystem string `json:"ecosystem"`
					PURL      string `json:"purl"`
				} `json:"package"`
				Vulnerabilities []OSVVulnerability `json:"vulnerabilities"`
				Groups          []struct {
					IDs         []string `json:"ids"`
					Aliases     []string `json:"aliases"`
					MaxSeverity string   `json:"max_severity"`
				} `json:"groups"`
			} `json:"packages"`
		} `json:"results"`
	}
	if err := json.Unmarshal(data, &document); err != nil {
		return OSVScannerResult{}, fmt.Errorf("decode osv-scanner json: %w", err)
	}
	result := OSVScannerResult{
		Findings: []OSVScannerFinding{},
		Packages: []Package{},
		Files:    []string{},
	}
	seenFindings := map[string]bool{}
	seenPackages := map[string]bool{}
	seenFiles := map[string]bool{}
	for _, source := range document.Results {
		sourceFile := normalizeOSVScannerSourcePath(source.Source.Path, workspaceRoot)
		if sourceFile != "" && !seenFiles[sourceFile] {
			seenFiles[sourceFile] = true
			result.Files = append(result.Files, sourceFile)
		}
		for _, rawPackage := range source.Packages {
			ecosystem := OSVEcosystem(rawPackage.Package.Ecosystem)
			name := strings.TrimSpace(rawPackage.Package.Name)
			version := strings.TrimSpace(rawPackage.Package.Version)
			if name == "" || version == "" {
				continue
			}
			pkg := Package{
				Ecosystem:  ecosystem,
				Name:       name,
				Version:    version,
				PURL:       strings.TrimSpace(rawPackage.Package.PURL),
				Scope:      "production",
				SourceFile: sourceFile,
			}
			if pkg.PURL == "" {
				pkg.PURL = purlForPackage(ecosystem, name, version)
			}
			pkgKey := strings.ToLower(pkg.Ecosystem) + "|" + pkg.Name + "|" + pkg.Version + "|" + pkg.SourceFile
			if !seenPackages[pkgKey] {
				seenPackages[pkgKey] = true
				result.Packages = append(result.Packages, pkg)
			}
			for _, vuln := range rawPackage.Vulnerabilities {
				if strings.TrimSpace(vuln.ID) == "" || strings.TrimSpace(vuln.Withdrawn) != "" {
					continue
				}
				groupMaxSeverity := ""
				for _, group := range rawPackage.Groups {
					for _, id := range group.IDs {
						if id == vuln.ID {
							groupMaxSeverity = group.MaxSeverity
							break
						}
					}
					if groupMaxSeverity != "" {
						break
					}
				}
				findingKey := vuln.ID + "|" + pkgKey
				if seenFindings[findingKey] {
					continue
				}
				seenFindings[findingKey] = true
				fixedVersion := FixedVersionForQuery(vuln, pkg.Ecosystem, pkg.Name, pkg.Version)
				result.Findings = append(result.Findings, OSVScannerFinding{
					ID:           strings.TrimSpace(vuln.ID),
					Summary:      strings.TrimSpace(vuln.Summary),
					Details:      strings.TrimSpace(vuln.Details),
					Aliases:      append([]string(nil), vuln.Aliases...),
					Severity:     osvScannerFindingSeverity(vuln, groupMaxSeverity),
					Package:      pkg,
					FixedVersion: fixedVersion,
					SourceFile:   sourceFile,
				})
			}
		}
	}
	return result, nil
}

func osvScannerFindingSeverity(vuln OSVVulnerability, groupMaxSeverity string) string {
	if severity := OSVSeverityFromEntries(vuln.Severity); severity != "" {
		return severity
	}
	if vuln.DatabaseSpecific != nil {
		for _, key := range []string{"severity", "cvss_severity", "github_severity"} {
			if value, ok := vuln.DatabaseSpecific[key].(string); ok {
				if severity := SeverityFromScoreString(value); severity != "" {
					return severity
				}
			}
		}
	}
	if severity := SeverityFromScoreString(groupMaxSeverity); severity != "" {
		return severity
	}
	return "unknown"
}

func normalizeOSVScannerSourcePath(value, workspaceRoot string) string {
	value = strings.ReplaceAll(strings.TrimSpace(value), "\\", "/")
	if value == "" {
		return "osv-scanner"
	}
	root := strings.TrimRight(strings.ReplaceAll(strings.TrimSpace(workspaceRoot), "\\", "/"), "/")
	if root != "" {
		if value == root {
			value = "."
		} else if strings.HasPrefix(value, root+"/") {
			value = strings.TrimPrefix(value, root+"/")
		}
	}
	value = strings.TrimPrefix(value, "./")
	value = path.Clean(value)
	if value == "." || value == "" {
		return "osv-scanner"
	}
	if strings.HasPrefix(value, "/") {
		// Never expose an absolute host path outside the workspace.
		value = path.Base(value)
	}
	return value
}

// ToFinding converts an OSV-Scanner finding into the shared scanner.Finding
// wire contract.
func (f OSVScannerFinding) ToFinding() scanner.Finding {
	title := f.Summary
	if title == "" {
		title = f.ID
	}
	message := f.Details
	if message == "" {
		message = f.Summary
	}
	packageKey := f.Package.PURL
	if packageKey == "" {
		packageKey = f.Package.Ecosystem + ":" + f.Package.Name + "@" + f.Package.Version
	}
	severity := f.Severity
	if severity == "" {
		severity = "unknown"
	}
	evidence := map[string]any{
		"advisory_id":     f.ID,
		"aliases":         append([]string(nil), f.Aliases...),
		"ecosystem":       f.Package.Ecosystem,
		"package":         f.Package.PURL,
		"name":            f.Package.Name,
		"version":         f.Package.Version,
		"source_file":     f.SourceFile,
		"fixed_version":   f.FixedVersion,
		"severity_source": "osv-scanner",
	}
	return scanner.Finding{
		Engine:      "osv-scanner",
		RuleID:      f.ID,
		Title:       title,
		Message:     message,
		Severity:    severity,
		Confidence:  0.9,
		Path:        f.SourceFile,
		StartLine:   1,
		EndLine:     1,
		Fingerprint: "osv:" + f.ID + ":" + packageKey,
		Evidence:    evidence,
	}
}

// OSVScannerFindingsFromScanner reconstructs structured OSV-Scanner findings
// from the generic scanner.Finding response returned by the runner.
func OSVScannerFindingsFromScanner(findings []scanner.Finding) []OSVScannerFinding {
	out := make([]OSVScannerFinding, 0, len(findings))
	for _, finding := range findings {
		if finding.Engine != "osv-scanner" {
			continue
		}
		evidence := finding.Evidence
		ecosystem := evidenceString(evidence, "ecosystem")
		name := evidenceString(evidence, "name")
		version := evidenceString(evidence, "version")
		sourceFile := evidenceString(evidence, "source_file")
		if sourceFile == "" {
			sourceFile = finding.Path
		}
		pkg := Package{
			Ecosystem:  ecosystem,
			Name:       name,
			Version:    version,
			PURL:       evidenceString(evidence, "package"),
			Scope:      "production",
			SourceFile: sourceFile,
		}
		if pkg.PURL == "" {
			pkg.PURL = purlForPackage(ecosystem, name, version)
		}
		out = append(out, OSVScannerFinding{
			ID:           firstNonEmpty(evidenceString(evidence, "advisory_id"), finding.RuleID),
			Summary:      finding.Title,
			Details:      finding.Message,
			Aliases:      evidenceStringSlice(evidence, "aliases"),
			Severity:     finding.Severity,
			Package:      pkg,
			FixedVersion: evidenceString(evidence, "fixed_version"),
			SourceFile:   sourceFile,
		})
	}
	return out
}

// AdvisoryMatch converts a normalized OSV-Scanner finding into the SCA
// advisory-match contract persisted on dependency snapshots.
func (f OSVScannerFinding) AdvisoryMatch() AdvisoryMatch {
	pkg := f.Package
	if pkg.SourceFile == "" {
		pkg.SourceFile = f.SourceFile
	}
	title := f.Summary
	if title == "" {
		title = f.ID
	}
	summary := f.Details
	if summary == "" {
		summary = f.Summary
	}
	severity := f.Severity
	if severity == "" {
		severity = "unknown"
	}
	return AdvisoryMatch{
		Advisory: Advisory{
			ID:           f.ID,
			Title:        title,
			Summary:      summary,
			Severity:     severity,
			Ecosystem:    pkg.Ecosystem,
			Package:      pkg.Name,
			Affected:     []string{pkg.Version},
			FixedVersion: f.FixedVersion,
			Aliases:      append([]string(nil), f.Aliases...),
		},
		Package:        pkg,
		MatcherVersion: "osv-scanner-v1",
	}
}

func evidenceString(evidence map[string]any, key string) string {
	if evidence == nil {
		return ""
	}
	if value, ok := evidence[key].(string); ok {
		return strings.TrimSpace(value)
	}
	return ""
}

func evidenceStringSlice(evidence map[string]any, key string) []string {
	if evidence == nil {
		return nil
	}
	switch values := evidence[key].(type) {
	case []string:
		return append([]string(nil), values...)
	case []any:
		out := make([]string, 0, len(values))
		for _, value := range values {
			if text, ok := value.(string); ok && strings.TrimSpace(text) != "" {
				out = append(out, text)
			}
		}
		return out
	default:
		return nil
	}
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}
