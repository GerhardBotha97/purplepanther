// Package license applies a deterministic organization policy to the license
// metadata observed in a dependency inventory.
package license

import (
	"sort"
	"strings"

	"github.com/purplepanther/purplepanther/internal/sca"
)

// Policy is a simple allow/deny policy over SPDX license identifiers.
type Policy struct {
	Allow []string
	Deny  []string
}

// DefaultPolicy denies the AGPL example used in the product documentation.
func DefaultPolicy() Policy {
	return Policy{Deny: []string{"AGPL-3.0-only"}}
}

// Finding is one license policy observation.
type Finding struct {
	Package  sca.Package `json:"package"`
	License  string      `json:"license"`
	Status   string      `json:"status"`
	Severity string      `json:"severity"`
	Reason   string      `json:"reason"`
}

// Evaluate returns denied and missing-license findings. Allowed packages do not
// produce findings.
func Evaluate(inventory sca.Inventory, policy Policy) []Finding {
	var out []Finding
	for _, pkg := range inventory.Packages {
		expression := strings.TrimSpace(pkg.License)
		if expression == "" || !usableLicenseExpression(expression) {
			out = append(out, Finding{
				Package:  pkg,
				Status:   "missing",
				Severity: "low",
				Reason:   "no declared or detected license metadata",
			})
			continue
		}
		allowed, reason := evaluate(expression, policy)
		if allowed {
			continue
		}
		out = append(out, Finding{
			Package:  pkg,
			License:  expression,
			Status:   "denied",
			Severity: "high",
			Reason:   reason,
		})
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Package.Name != out[j].Package.Name {
			return out[i].Package.Name < out[j].Package.Name
		}
		return out[i].Package.Version < out[j].Package.Version
	})
	return out
}

func usableLicenseExpression(expression string) bool {
	trimmed := strings.TrimSpace(expression)
	if trimmed == "" || strings.EqualFold(trimmed, "NOASSERTION") || strings.EqualFold(trimmed, "NONE") ||
		strings.EqualFold(trimmed, "UNKNOWN") {
		return false
	}
	upper := strings.ToUpper(trimmed)
	if strings.HasPrefix(upper, "SEE LICENSE IN ") {
		return false
	}
	if strings.HasPrefix(upper, "LICENSEREF-") && !strings.Contains(trimmed, " ") {
		return false
	}
	return true
}

func evaluate(expression string, policy Policy) (bool, string) {
	expression = strings.ReplaceAll(expression, "(", "")
	expression = strings.ReplaceAll(expression, ")", "")
	expression = strings.TrimSpace(expression)
	if !usableLicenseExpression(expression) {
		return false, "license expression has no usable identifier"
	}

	// OR alternatives are satisfiable if any branch is acceptable.
	if strings.Contains(strings.ToUpper(expression), " OR ") {
		for _, part := range splitOperator(expression, "OR") {
			if allowed, _ := evaluate(part, policy); allowed {
				return true, ""
			}
		}
		return false, "no OR alternative satisfies the policy"
	}
	// AND requires every branch to be acceptable.
	if strings.Contains(strings.ToUpper(expression), " AND ") {
		for _, part := range splitOperator(expression, "AND") {
			if allowed, reason := evaluate(part, policy); !allowed {
				return false, reason
			}
		}
		return true, ""
	}

	// SPDX license exceptions modify the base license; apply policy to the
	// base identifier unless the full expression is explicitly listed.
	base := expression
	if index := strings.Index(strings.ToUpper(expression), " WITH "); index > 0 {
		base = strings.TrimSpace(expression[:index])
	}
	id := normalizeLicenseID(strings.TrimSpace(strings.TrimSuffix(base, "+")))
	for _, denied := range policy.Deny {
		deniedID := normalizeLicenseID(denied)
		if strings.EqualFold(id, deniedID) || strings.EqualFold(strings.TrimSuffix(id, "+"), strings.TrimSuffix(deniedID, "+")) {
			return false, "license " + id + " is denied by policy"
		}
	}
	if len(policy.Allow) > 0 {
		for _, allowed := range policy.Allow {
			allowedID := normalizeLicenseID(allowed)
			if strings.EqualFold(id, allowedID) {
				return true, ""
			}
		}
		full := normalizeLicenseID(expression)
		for _, allowed := range policy.Allow {
			if strings.EqualFold(full, normalizeLicenseID(allowed)) {
				return true, ""
			}
		}
		return false, "license " + id + " is not on the allow list"
	}
	return true, ""
}

// normalizeLicenseID maps common free-text SPDX names to canonical IDs so
// policy deny/allow lists match metadata from lockfiles and SBOMs.
func normalizeLicenseID(value string) string {
	trimmed := strings.TrimSpace(value)
	key := strings.ToLower(strings.Join(strings.Fields(trimmed), " "))
	switch key {
	case "mit", "mit license", "the mit license", "expat":
		return "MIT"
	case "apache 2", "apache 2.0", "apache-2", "apache-2.0", "apache license 2.0", "apache license, version 2.0", "asl 2.0":
		return "Apache-2.0"
	case "bsd 3-clause", "bsd-3-clause", "3-clause bsd", "new bsd", "modified bsd":
		return "BSD-3-Clause"
	case "bsd 2-clause", "bsd-2-clause", "2-clause bsd", "simplified bsd":
		return "BSD-2-Clause"
	case "agpl-3.0", "agpl-3.0-only", "agplv3", "gnu affero general public license v3.0", "gnu agpl v3.0":
		return "AGPL-3.0-only"
	case "agpl-3.0-or-later", "agplv3+":
		return "AGPL-3.0-or-later"
	case "gpl-2.0", "gpl-2.0-only", "gplv2", "gnu general public license v2.0":
		return "GPL-2.0-only"
	case "gpl-2.0-or-later", "gplv2+":
		return "GPL-2.0-or-later"
	case "gpl-3.0", "gpl-3.0-only", "gplv3", "gnu general public license v3.0":
		return "GPL-3.0-only"
	case "gpl-3.0-or-later", "gplv3+":
		return "GPL-3.0-or-later"
	case "lgpl-2.1", "lgpl-2.1-only", "lgplv2.1":
		return "LGPL-2.1-only"
	case "lgpl-2.1-or-later", "lgplv2.1+":
		return "LGPL-2.1-or-later"
	case "lgpl-3.0", "lgpl-3.0-only", "lgplv3", "gnu lesser general public license v3.0":
		return "LGPL-3.0-only"
	case "lgpl-3.0-or-later", "lgplv3+":
		return "LGPL-3.0-or-later"
	case "mpl-2.0", "mpl 2.0", "mozilla public license 2.0":
		return "MPL-2.0"
	case "isc", "isc license", "isc license (iscl)":
		return "ISC"
	case "unlicense", "the unlicense":
		return "Unlicense"
	case "cc0", "cc0 1.0", "cc0-1.0":
		return "CC0-1.0"
	case "zlib", "zlib license":
		return "Zlib"
	case "wtfpl", "wtfpl license":
		return "WTFPL"
	case "python-2.0", "psf-2.0", "python software foundation license":
		return "Python-2.0"
	case "postgresql", "postgresql license":
		return "PostgreSQL"
	default:
		return trimmed
	}
}

func splitOperator(expression, operator string) []string {
	upper := strings.ToUpper(expression)
	parts := []string{}
	start := 0
	needle := " " + operator + " "
	for {
		index := strings.Index(upper[start:], needle)
		if index < 0 {
			parts = append(parts, strings.TrimSpace(expression[start:]))
			break
		}
		index += start
		parts = append(parts, strings.TrimSpace(expression[start:index]))
		start = index + len(needle)
	}
	return parts
}
