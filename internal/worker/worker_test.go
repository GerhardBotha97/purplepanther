package worker

import (
	"testing"

	"github.com/purplepanther/purplepanther/internal/sca"
	"github.com/purplepanther/purplepanther/internal/scanner"
)

func TestInventoryCoverageComplete(t *testing.T) {
	if !inventoryCoverageComplete(sca.Inventory{}) {
		t.Fatal("empty limitations should be complete")
	}
	if inventoryCoverageComplete(sca.Inventory{Limitations: []string{"flask>=3 is unpinned"}}) {
		t.Fatal("reported parser limitations must be incomplete")
	}
}

func TestSecurityCheckConclusion(t *testing.T) {
	cases := []struct {
		name             string
		conclusion       string
		coverageComplete bool
		maxSeverity      string
		threshold        string
		secretOutcome    scanner.Outcome
		want             string
	}{
		{name: "clean complete", conclusion: "success", coverageComplete: true, threshold: "high", secretOutcome: scanner.OutcomeSuccess, want: "success"},
		{name: "incomplete coverage fails", conclusion: "success", coverageComplete: false, threshold: "high", secretOutcome: scanner.OutcomeSuccess, want: "failure"},
		{name: "high finding fails", conclusion: "neutral", coverageComplete: true, maxSeverity: "high", threshold: "high", secretOutcome: scanner.OutcomeSuccess, want: "failure"},
		{name: "medium finding passes high threshold", conclusion: "neutral", coverageComplete: true, maxSeverity: "medium", threshold: "high", secretOutcome: scanner.OutcomeSuccess, want: "success"},
		{name: "incomplete scan outcome fails", conclusion: "success", coverageComplete: true, threshold: "high", secretOutcome: scanner.OutcomeTimeout, want: "failure"},
		{name: "incomplete coverage overrides clean secrets", conclusion: "success", coverageComplete: false, maxSeverity: "low", threshold: "high", secretOutcome: scanner.OutcomeSuccess, want: "failure"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := securityCheckConclusion(tc.conclusion, tc.coverageComplete, tc.maxSeverity, tc.threshold, tc.secretOutcome); got != tc.want {
				t.Fatalf("securityCheckConclusion() = %q, want %q", got, tc.want)
			}
		})
	}
}
