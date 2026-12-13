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
		if expression == "" {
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

func evaluate(expression string, policy Policy) (bool, string) {
	expression = strings.ReplaceAll(expression, "(", "")
	expression = strings.ReplaceAll(expression, ")", "")
	expression = strings.TrimSpace(expression)
	if expression == "" || strings.EqualFold(expression, "NOASSERTION") || strings.EqualFold(expression, "NONE") {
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

	id := strings.TrimSpace(strings.TrimSuffix(expression, "+"))
	for _, denied := range policy.Deny {
		if strings.EqualFold(id, denied) || strings.EqualFold(strings.TrimSuffix(id, "+"), strings.TrimSuffix(denied, "+")) {
			return false, "license " + id + " is denied by policy"
		}
	}
	if len(policy.Allow) > 0 {
		for _, allowed := range policy.Allow {
			if strings.EqualFold(id, allowed) {
				return true, ""
			}
		}
		return false, "license " + id + " is not on the allow list"
	}
	return true, ""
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
