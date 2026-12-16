package sca

import (
	"encoding/json"
	"math"
	"strconv"
	"strings"
)

// OSVSeverity is one severity entry from an OSV record or OSV-Scanner output.
type OSVSeverity struct {
	Type  string `json:"type"`
	Score string `json:"score"`
}

// NormalizeSeverityLabel normalizes ecosystem severity labels.
func NormalizeSeverityLabel(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "critical":
		return "critical"
	case "high":
		return "high"
	case "moderate", "medium":
		return "medium"
	case "low":
		return "low"
	default:
		return ""
	}
}

// SeverityFromCVSS maps a CVSS base score to a PurplePanther severity label.
func SeverityFromCVSS(score float64) string {
	switch {
	case score >= 9.0:
		return "critical"
	case score >= 7.0:
		return "high"
	case score >= 4.0:
		return "medium"
	case score > 0:
		return "low"
	default:
		return "unknown"
	}
}

// SeverityFromScoreString parses a severity label, numeric score, or CVSS v3
// vector string.
func SeverityFromScoreString(value string) string {
	score := strings.TrimSpace(value)
	if score == "" {
		return ""
	}
	if label := NormalizeSeverityLabel(score); label != "" {
		return label
	}
	if base, ok := ParseCVSS3Score(score); ok {
		return SeverityFromCVSS(base)
	}
	if number, err := strconv.ParseFloat(score, 64); err == nil && number >= 0 && number <= 10 {
		return SeverityFromCVSS(number)
	}
	return ""
}

// OSVSeverityFromEntries extracts the first recognizable severity from OSV
// severity entries.
func OSVSeverityFromEntries(entries []OSVSeverity) string {
	for _, entry := range entries {
		if severity := SeverityFromScoreString(entry.Score); severity != "" {
			return severity
		}
	}
	return ""
}

// OSVSeverityLabel parses the JSON severity array stored on advisory rows.
func OSVSeverityLabel(raw []byte) string {
	var entries []OSVSeverity
	if err := json.Unmarshal(raw, &entries); err == nil {
		if severity := OSVSeverityFromEntries(entries); severity != "" {
			return severity
		}
	}
	return "unknown"
}

// ParseCVSS3Score computes the CVSS v3.x base score from a vector string.
func ParseCVSS3Score(vector string) (float64, bool) {
	metrics := map[string]string{}
	for _, part := range strings.Split(vector, "/") {
		if key, value, ok := strings.Cut(part, ":"); ok {
			metrics[strings.ToUpper(key)] = strings.ToUpper(value)
		}
	}
	av, okAV := map[string]float64{"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}[metrics["AV"]]
	ac, okAC := map[string]float64{"L": 0.77, "H": 0.44}[metrics["AC"]]
	ui, okUI := map[string]float64{"N": 0.85, "R": 0.62}[metrics["UI"]]
	scopeChanged := metrics["S"] == "C"
	prTable := map[string]float64{"N": 0.85, "L": 0.62, "H": 0.27}
	if scopeChanged {
		prTable = map[string]float64{"N": 0.85, "L": 0.68, "H": 0.5}
	}
	pr, okPR := prTable[metrics["PR"]]
	cia := map[string]float64{"H": 0.56, "L": 0.22, "N": 0}
	conf, okC := cia[metrics["C"]]
	integ, okI := cia[metrics["I"]]
	avail, okA := cia[metrics["A"]]
	if !okAV || !okAC || !okPR || !okUI || !okC || !okI || !okA {
		return 0, false
	}
	iss := 1 - (1-conf)*(1-integ)*(1-avail)
	if iss <= 0 {
		return 0, true
	}
	impact := 6.42 * iss
	if scopeChanged {
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	}
	exploitability := 8.22 * av * ac * pr * ui
	score := impact + exploitability
	if scopeChanged {
		score = math.Min(1.08*score, 10)
	} else {
		score = math.Min(score, 10)
	}
	return math.Ceil(score*10) / 10, true
}
