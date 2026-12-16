package worker

import (
	"context"
	"encoding/json"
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
			Ecosystem    string `json:"ecosystem"`
			Package      string `json:"package"`
			Version      string `json:"version"`
			FixedVersion string `json:"fixed_version,omitempty"`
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
			if group.FixedVersion == "" && item.FixedVersion != "" {
				group.FixedVersion = item.FixedVersion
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
	return sca.OSVSeverityLabel(raw)
}

func severityFromCVSS(score float64) string {
	return sca.SeverityFromCVSS(score)
}

func parseCVSS3Score(vector string) (float64, bool) {
	return sca.ParseCVSS3Score(vector)
}
