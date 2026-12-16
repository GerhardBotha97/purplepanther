package remediate

import (
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

// PRCommentMarker identifies the managed PurplePanther pull request comment.
const PRCommentMarker = "<!-- purplepanther:pr-scan-comment -->"

// CommentFinding is one finding rendered into the pull request comment.
type CommentFinding struct {
	Engine    string
	Title     string
	Severity  string
	Path      string
	StartLine int
	EndLine   int
}

// CommentData describes the consolidated pull request security comment.
type CommentData struct {
	RepositoryName       string
	PullRequestNumber    int
	HeadRevision         string
	Findings             []CommentFinding
	VerificationStatus   string
	VerificationSummary  string
	RemediationID        string
	RemediationStatus    string
	ActionURL            string
	CopyFixURL           string
	ConsoleURL           string
	FixPullRequestURL    string
	FixPullRequestNumber int
	FixedCount           int
	ManualCount          int
	Error                string
	UpdatedAt            time.Time
}

const maxCommentTableRunes = 54000

// RenderComment builds the Markdown comment containing every finding and the
// Fix now action link.
func RenderComment(data CommentData) string {
	var b strings.Builder
	b.WriteString(PRCommentMarker)
	b.WriteString("\n## PurplePanther security review\n\n")

	revision := shortRevision(data.HeadRevision)
	findingCount := len(data.Findings)
	if findingCount == 0 {
		b.WriteString("PurplePanther identified **no findings** on this revision")
		if revision != "" {
			b.WriteString(" (`" + revision + "`)")
		}
		b.WriteString(".\n")
	} else {
		b.WriteString(fmt.Sprintf("PurplePanther identified **%d finding%s** on this revision", findingCount, plural(findingCount)))
		if revision != "" {
			b.WriteString(" (`" + revision + "`)")
		}
		b.WriteString(".\n\n")

		sorted := append([]CommentFinding(nil), data.Findings...)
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

		b.WriteString("| Severity | Engine | Finding | Location |\n")
		b.WriteString("| --- | --- | --- | --- |\n")
		rendered := 0
		for _, finding := range sorted {
			row := fmt.Sprintf("| %s | %s | %s | %s |\n",
				mdCell(defaultString(finding.Severity, "unknown")),
				mdCell(engineLabel(finding.Engine)),
				mdCell(truncateRunes(defaultString(finding.Title, "Finding"), 160)),
				mdLocation(finding),
			)
			if b.Len()+len(row) > maxCommentTableRunes {
				break
			}
			b.WriteString(row)
			rendered++
		}
		if rendered < len(sorted) {
			b.WriteString(fmt.Sprintf("\n_%d additional finding(s) are available in the PurplePanther console._\n", len(sorted)-rendered))
		}
		b.WriteString("\n")
	}

	if strings.TrimSpace(data.ConsoleURL) != "" {
		b.WriteString(fmt.Sprintf("[Open PurplePanther console](%s)\n\n", data.ConsoleURL))
	}

	if findingCount > 0 && highestSeverityRank(data.Findings) < severityRank("medium") {
		b.WriteString("No medium, high, or critical findings were identified; no remediation actions are attached.\n\n")
	}

	switch data.RemediationStatus {
	case "offered":
		if data.ActionURL != "" || data.CopyFixURL != "" {
			var links []string
			if data.ActionURL != "" {
				links = append(links, fmt.Sprintf("**[🔧 Fix now →](%s)**", data.ActionURL))
			}
			if data.CopyFixURL != "" {
				links = append(links, fmt.Sprintf("**[📋 Copy fix](%s)**", data.CopyFixURL))
			}
			b.WriteString(strings.Join(links, " · ") + "\n\n")
			if data.ActionURL != "" {
				b.WriteString("Click **Fix now** and the PurplePanther GitHub App will create a fix pull request. ")
			}
			if data.CopyFixURL != "" {
				b.WriteString("Click **Copy fix** to open a ready-to-paste fix prompt you can feed into your coding agent.")
			}
			b.WriteString("\n")
		} else {
			b.WriteString("Automated remediation is not available because the action signing key is not configured.\n")
		}
	case "queued", "running":
		b.WriteString("**Fix now requested** — PurplePanther is preparing a fix pull request. Progress is recorded in the PurplePanther console.\n")
	case "succeeded", "partial", "manual_required":
		if data.FixPullRequestURL != "" {
			label := fmt.Sprintf("#%d", data.FixPullRequestNumber)
			if data.FixPullRequestNumber == 0 {
				label = "fix pull request"
			}
			b.WriteString(fmt.Sprintf("**Fix proposed:** [%s](%s) — %d automated fix(es) proposed, %d item(s) need manual review.\n",
				label, data.FixPullRequestURL, data.FixedCount, data.ManualCount))
		} else {
			b.WriteString(fmt.Sprintf("**Remediation complete:** %d item(s) need manual review; no safe automated edits were available.\n", data.ManualCount))
		}
		if strings.TrimSpace(data.ConsoleURL) != "" {
			b.WriteString("The remediation record is available in the PurplePanther console.\n")
		}
	case "failed":
		message := "PurplePanther could not create the fix."
		if strings.TrimSpace(data.Error) != "" {
			message = "PurplePanther could not create the fix: " + truncateRunes(strings.ReplaceAll(data.Error, "\n", " "), 220)
		}
		b.WriteString("**Remediation failed** — " + message + "\n")
	case "cancelled":
		b.WriteString("**Remediation superseded** — a newer revision of this pull request has a newer review comment.\n")
	}

	if strings.TrimSpace(data.VerificationStatus) != "" {
		b.WriteString("\n### Verification\n\n")
		b.WriteString(fmt.Sprintf("- **Status:** `%s`", mdCell(data.VerificationStatus)))
		if strings.TrimSpace(data.VerificationSummary) != "" {
			b.WriteString(" — " + mdCell(data.VerificationSummary))
		}
		b.WriteString("\n")
	}

	updated := data.UpdatedAt
	if updated.IsZero() {
		updated = time.Now().UTC()
	}
	b.WriteString("\n---\n<sub>Updated " + updated.UTC().Format("2006-01-02 15:04 UTC") + " · PurplePanther</sub>\n")
	return b.String()
}

func location(finding CommentFinding) string {
	if finding.Path == "" {
		return "—"
	}
	if finding.StartLine <= 0 {
		return finding.Path
	}
	if finding.EndLine > finding.StartLine {
		return fmt.Sprintf("%s:%d-%d", finding.Path, finding.StartLine, finding.EndLine)
	}
	return fmt.Sprintf("%s:%d", finding.Path, finding.StartLine)
}

func mdLocation(finding CommentFinding) string {
	if finding.Path == "" {
		return "—"
	}
	return "`" + mdCell(location(finding)) + "`"
}

func engineLabel(engine string) string {
	switch engine {
	case "betterleaks":
		return "Secrets"
	case "sca":
		return "SCA"
	case "license":
		return "License"
	case "ai_sast":
		return "AI SAST"
	default:
		return defaultString(engine, "Other")
	}
}

func mdCell(value string) string {
	value = strings.ReplaceAll(value, "\r", " ")
	value = strings.ReplaceAll(value, "\n", " ")
	value = strings.ReplaceAll(value, "|", "\\|")
	value = strings.ReplaceAll(value, "`", "'")
	return value
}

func truncateRunes(value string, max int) string {
	if max <= 0 || utf8.RuneCountInString(value) <= max {
		return value
	}
	runes := []rune(value)
	return string(runes[:max-1]) + "…"
}

func shortRevision(revision string) string {
	if len(revision) > 12 {
		return revision[:12]
	}
	return revision
}

func defaultString(value, fallback string) string {
	if strings.TrimSpace(value) == "" {
		return fallback
	}
	return value
}

func plural(count int) string {
	if count == 1 {
		return ""
	}
	return "s"
}

func severityRank(value string) int {
	switch strings.ToLower(value) {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}

func highestSeverityRank(findings []CommentFinding) int {
	highest := 0
	for _, finding := range findings {
		if rank := severityRank(finding.Severity); rank > highest {
			highest = rank
		}
	}
	return highest
}
