package worker

import (
	"context"
	"encoding/json"
	"math"
	"strconv"
	"strings"

	"github.com/purplepanther/purplepanther/internal/sca"
)

// loadAdvisories merges synced OSV advisories with the embedded offline fixture
// so fresh installs still work before the first sync completes.
func (w *worker) loadAdvisories(ctx context.Context) ([]sca.Advisory, error) {
	fixtures, err := sca.LoadAdvisories()
	if err != nil {
		return nil, err
	}
	synced, syncedErr := w.st.ListSyncedAdvisories(ctx)
	if syncedErr != nil || len(synced) == 0 {
		return fixtures, nil
	}
	out := make([]sca.Advisory, 0, len(fixtures)+len(synced))
	fixtureIDs := map[string]bool{}
	for _, advisory := range fixtures {
		fixtureIDs[advisory.ID] = true
		out = append(out, advisory)
	}
	for _, record := range synced {
		if fixtureIDs[record.ID] {
			continue
		}
		var affected []struct {
			Ecosystem string `json:"ecosystem"`
			Package   string `json:"package"`
			Version   string `json:"version"`
		}
		if err := json.Unmarshal(record.Affected, &affected); err != nil {
			continue
		}
		groups := map[string]*sca.Advisory{}
		order := []string{}
		for _, item := range affected {
			if item.Ecosystem == "" || item.Package == "" || item.Version == "" {
				continue
			}
			key := strings.ToLower(item.Ecosystem) + "|" + item.Package
			group := groups[key]
			if group == nil {
				group = &sca.Advisory{
					ID: record.ID, Title: record.Summary, Summary: record.Summary,
					Severity: osvSeverity(record.Severity), Ecosystem: item.Ecosystem,
					Package: item.Package, Aliases: decodeAliases(record.Aliases),
				}
				groups[key] = group
				order = append(order, key)
			}
			duplicate := false
			for _, version := range group.Affected {
				if version == item.Version {
					duplicate = true
					break
				}
			}
			if !duplicate {
				group.Affected = append(group.Affected, item.Version)
			}
		}
		for _, key := range order {
			advisory := groups[key]
			if len(advisory.Affected) == 0 {
				continue
			}
			advisory.Affected = append([]string(nil), advisory.Affected...)
			out = append(out, *advisory)
		}
	}
	return out, nil
}

func decodeAliases(raw []byte) []string {
	var aliases []string
	_ = json.Unmarshal(raw, &aliases)
	return aliases
}

func osvSeverity(raw []byte) string {
	var entries []struct {
		Type  string `json:"type"`
		Score string `json:"score"`
	}
	if err := json.Unmarshal(raw, &entries); err == nil {
		for _, entry := range entries {
			score := strings.TrimSpace(entry.Score)
			label := strings.ToLower(score)
			switch {
			case label == "critical" || label == "high" || label == "medium" || label == "low":
				return label
			case strings.HasPrefix(strings.ToUpper(score), "CVSS:3"):
				if base, ok := parseCVSS3Score(score); ok {
					return severityFromCVSS(base)
				}
			default:
				if value, err := strconv.ParseFloat(score, 64); err == nil && value >= 0 && value <= 10 {
					return severityFromCVSS(value)
				}
			}
		}
	}
	return "unknown"
}

func severityFromCVSS(score float64) string {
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

// parseCVSS3Score computes the CVSS v3.x base score from a vector string.
func parseCVSS3Score(vector string) (float64, bool) {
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
