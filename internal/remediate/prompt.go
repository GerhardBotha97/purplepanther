package remediate

import (
	"fmt"
	"sort"
	"strings"
)

// FixPromptFinding is one finding included in a copyable remediation brief.
type FixPromptFinding struct {
	Engine      string
	Title       string
	Description string
	Severity    string
	CWE         string
	Path        string
	StartLine   int
	EndLine     int
	Evidence    map[string]any
}

// FixPromptData describes a remediation brief for an engineer's coding agent.
type FixPromptData struct {
	Repository        string
	PullRequestNumber int
	Revision          string
	Findings          []FixPromptFinding
}

// RenderFixPrompt builds a ready-to-paste prompt an engineer can feed into a
// coding agent as an alternative to letting the GitHub App open a fix PR.
func RenderFixPrompt(data FixPromptData) string {
	var b strings.Builder
	b.WriteString("Fix the security findings below in ")
	b.WriteString(defaultString(data.Repository, "this repository"))
	if data.PullRequestNumber > 0 {
		fmt.Fprintf(&b, " for pull request #%d", data.PullRequestNumber)
	}
	if strings.TrimSpace(data.Revision) != "" {
		fmt.Fprintf(&b, " at revision `%s`", shortRevision(data.Revision))
	}
	b.WriteString(".\n\n")
	b.WriteString("Inspect the relevant files and tests first. Make minimal, behavior-preserving changes that address the findings without introducing secrets, credentials, new dependencies, network calls, or unrelated refactors. Prefer established safe APIs such as parameterized queries, output encoding, path canonicalization, command argument separation, URL allowlists, and strong cryptography where appropriate. After editing, run the relevant tests or explain why they could not be run.\n\n")

	sorted := append([]FixPromptFinding(nil), data.Findings...)
	sort.SliceStable(sorted, func(i, j int) bool {
		ri, rj := severityRank(sorted[i].Severity), severityRank(sorted[j].Severity)
		if ri != rj {
			return ri > rj
		}
		if sorted[i].Engine != sorted[j].Engine {
			return sorted[i].Engine < sorted[j].Engine
		}
		if sorted[i].Path != sorted[j].Path {
			return sorted[i].Path < sorted[j].Path
		}
		if sorted[i].StartLine != sorted[j].StartLine {
			return sorted[i].StartLine < sorted[j].StartLine
		}
		return sorted[i].Title < sorted[j].Title
	})

	if len(sorted) == 0 {
		b.WriteString("No findings were recorded for this revision.\n")
		return b.String()
	}
	fmt.Fprintf(&b, "Findings (%d):\n", len(sorted))
	for i, finding := range sorted {
		title := defaultString(finding.Title, "Finding")
		severity := defaultString(finding.Severity, "unknown")
		fmt.Fprintf(&b, "\n%d. [%s] %s\n", i+1, severity, promptText(title))
		fmt.Fprintf(&b, "   Engine: %s\n", promptText(engineLabel(finding.Engine)))
		if strings.TrimSpace(finding.CWE) != "" {
			fmt.Fprintf(&b, "   CWE: %s\n", promptText(finding.CWE))
		}
		locationValue := location(CommentFinding{Path: finding.Path, StartLine: finding.StartLine, EndLine: finding.EndLine})
		fmt.Fprintf(&b, "   Location: %s\n", promptText(locationValue))
		if strings.TrimSpace(finding.Description) != "" {
			fmt.Fprintf(&b, "   Description: %s\n", promptText(finding.Description))
		}
		appendPromptEvidence(&b, finding.Evidence)
	}
	b.WriteString("\nReport which findings you fixed and list any that still require a human decision.\n")
	return b.String()
}

func appendPromptEvidence(b *strings.Builder, evidence map[string]any) {
	if evidence == nil {
		return
	}
	appendValue := func(label, key string) {
		value := promptEvidenceValue(evidence[key])
		if value == "" {
			return
		}
		fmt.Fprintf(b, "   %s: %s\n", label, promptText(value))
	}
	appendValue("Package", "package")
	appendValue("Ecosystem", "ecosystem")
	appendValue("Name", "name")
	appendValue("Version", "version")
	appendValue("Fixed version", "fixed_version")
	appendValue("Advisory", "advisory_id")
	appendValue("License", "license")
	appendValue("Reason", "reason")
	appendValue("Rule", "rule_id")
	appendValue("Exploitability", "exploitability")
	appendValue("Suggested fix", "remediation")
}

func promptEvidenceValue(value any) string {
	switch typed := value.(type) {
	case nil:
		return ""
	case string:
		return strings.TrimSpace(typed)
	case []string:
		return strings.TrimSpace(strings.Join(typed, ", "))
	case []any:
		parts := make([]string, 0, len(typed))
		for _, item := range typed {
			if text := promptEvidenceValue(item); text != "" {
				parts = append(parts, text)
			}
		}
		return strings.Join(parts, ", ")
	case float64:
		if typed == float64(int64(typed)) {
			return fmt.Sprintf("%d", int64(typed))
		}
		return fmt.Sprintf("%g", typed)
	default:
		return strings.TrimSpace(fmt.Sprint(typed))
	}
}

func promptText(value string) string {
	value = strings.ReplaceAll(value, "\r\n", " ")
	value = strings.ReplaceAll(value, "\n", " ")
	value = strings.ReplaceAll(value, "\r", " ")
	value = strings.Join(strings.Fields(value), " ")
	return truncateRunes(value, 2000)
}
