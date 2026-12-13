package sca

import (
	"embed"
	"encoding/json"
	"fmt"
	"sort"
)

//go:embed advisories.json
var advisoryFS embed.FS

// LoadAdvisories returns the validated local advisory snapshot. In production
// this will be replaced by an OSV generation; the matcher contract stays the
// same.
func LoadAdvisories() ([]Advisory, error) {
	data, err := advisoryFS.ReadFile("advisories.json")
	if err != nil {
		return nil, fmt.Errorf("read advisory snapshot: %w", err)
	}
	var advisories []Advisory
	if err := json.Unmarshal(data, &advisories); err != nil {
		return nil, fmt.Errorf("decode advisory snapshot: %w", err)
	}
	return advisories, nil
}

// Match returns affected package/advisory pairs.
func Match(inventory Inventory, advisories []Advisory) []AdvisoryMatch {
	var out []AdvisoryMatch
	for _, advisory := range advisories {
		if advisory.Withdrawn {
			continue
		}
		for _, pkg := range inventory.Packages {
			if !sameEcosystem(pkg.Ecosystem, advisory.Ecosystem) || pkg.Name != advisory.Package {
				continue
			}
			for _, affected := range advisory.Affected {
				if pkg.Version == affected {
					out = append(out, AdvisoryMatch{Advisory: advisory, Package: pkg})
					break
				}
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Advisory.ID != out[j].Advisory.ID {
			return out[i].Advisory.ID < out[j].Advisory.ID
		}
		return out[i].Package.Name < out[j].Package.Name
	})
	return out
}

func sameEcosystem(a, b string) bool {
	return normalizeEcosystem(a) == normalizeEcosystem(b)
}

func normalizeEcosystem(value string) string {
	switch value {
	case "npm":
		return "npm"
	case "PyPI", "pypi":
		return "pypi"
	case "Go", "golang":
		return "golang"
	case "crates.io", "cargo":
		return "cargo"
	default:
		return value
	}
}
