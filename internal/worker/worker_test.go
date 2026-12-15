package worker

import (
	"strings"
	"testing"

	"github.com/purplepanther/purplepanther/internal/sca"
	"github.com/purplepanther/purplepanther/internal/scanner"
	"github.com/purplepanther/purplepanther/internal/store"
)

func TestSummarizePullRequestFindings(t *testing.T) {
	findings := []store.ScanRunFinding{
		{Severity: "low"},
		{Severity: "moderate"},
		{Severity: "high"},
		{Severity: "critical"},
		{Severity: "informational"},
		{Severity: "unknown"},
	}
	critical, high, medium, low, informational, highest := summarizePullRequestFindings(findings)
	if critical != 1 || high != 1 || medium != 1 || low != 1 || informational != 1 || highest != "critical" {
		t.Fatalf("unexpected summary: %d/%d/%d/%d/%d highest=%q", critical, high, medium, low, informational, highest)
	}
	_, _, _, low, informational, highest = summarizePullRequestFindings([]store.ScanRunFinding{{Severity: "low"}, {Severity: "info"}})
	if low != 1 || informational != 1 || highest != "low" {
		t.Fatalf("unexpected low summary: %d/%d highest=%q", low, informational, highest)
	}
}

func TestRemediationActionsAllowed(t *testing.T) {
	cases := []struct {
		name     string
		severity []string
		want     bool
	}{
		{name: "no findings", severity: nil, want: false},
		{name: "low only", severity: []string{"low"}, want: false},
		{name: "informational only", severity: []string{"informational"}, want: false},
		{name: "info only", severity: []string{"info"}, want: false},
		{name: "unknown only", severity: []string{"unknown"}, want: false},
		{name: "medium", severity: []string{"medium"}, want: true},
		{name: "high", severity: []string{"high"}, want: true},
		{name: "critical", severity: []string{"critical"}, want: true},
		{name: "mixed low and medium", severity: []string{"low", "medium"}, want: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			findings := make([]store.ScanRunFinding, 0, len(tc.severity))
			for _, severity := range tc.severity {
				findings = append(findings, store.ScanRunFinding{Severity: severity})
			}
			if got := remediationActionsAllowed(findings); got != tc.want {
				t.Fatalf("remediationActionsAllowed() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestInventoryCoverageComplete(t *testing.T) {
	if !inventoryCoverageComplete(sca.Inventory{}) {
		t.Fatal("empty limitations should be complete")
	}
	if inventoryCoverageComplete(sca.Inventory{Limitations: []string{"flask>=3 is unpinned"}}) {
		t.Fatal("reported parser limitations must be incomplete")
	}
}

func TestResolveBlockingPolicy(t *testing.T) {
	cases := []struct {
		name          string
		deployment    bool
		policy        store.BlockingPolicy
		repo          store.RepositorySettings
		wantEnforce   bool
		wantThreshold string
		wantBlockAI   bool
	}{
		{name: "default advisory", policy: store.BlockingPolicy{BlockSeverity: "off"}, wantEnforce: false, wantThreshold: "high"},
		{name: "org high", policy: store.BlockingPolicy{BlockSeverity: "high"}, wantEnforce: true, wantThreshold: "high"},
		{name: "org critical with AI", policy: store.BlockingPolicy{BlockSeverity: "critical", BlockAiSast: true}, wantEnforce: true, wantThreshold: "critical", wantBlockAI: true},
		{name: "repo override", policy: store.BlockingPolicy{BlockSeverity: "high"}, repo: store.RepositorySettings{Enforcement: true, SeverityThreshold: "low"}, wantEnforce: true, wantThreshold: "low"},
		{name: "deployment override", deployment: true, policy: store.BlockingPolicy{BlockSeverity: "off"}, wantEnforce: true, wantThreshold: "high"},
		{name: "AI checkbox ignored when advisory", policy: store.BlockingPolicy{BlockSeverity: "off", BlockAiSast: true}, wantEnforce: false, wantThreshold: "high"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			enforce, threshold, blockAI := resolveBlockingPolicy(tc.deployment, tc.policy, tc.repo)
			if enforce != tc.wantEnforce || threshold != tc.wantThreshold || blockAI != tc.wantBlockAI {
				t.Fatalf("resolveBlockingPolicy() = (%v, %q, %v), want (%v, %q, %v)", enforce, threshold, blockAI, tc.wantEnforce, tc.wantThreshold, tc.wantBlockAI)
			}
		})
	}
}

func TestAICheckOutcome(t *testing.T) {
	conclusion, summary := aiCheckOutcome(2, "high", "high", false)
	if conclusion != "neutral" || !strings.Contains(summary, "Advisory") {
		t.Fatalf("advisory outcome unexpected: %q %q", conclusion, summary)
	}
	conclusion, summary = aiCheckOutcome(2, "high", "high", true)
	if conclusion != "failure" || !strings.Contains(summary, "Blocking policy") {
		t.Fatalf("blocking outcome unexpected: %q %q", conclusion, summary)
	}
	conclusion, _ = aiCheckOutcome(2, "medium", "high", true)
	if conclusion != "success" {
		t.Fatalf("below-threshold outcome should pass, got %q", conclusion)
	}
	conclusion, _ = aiCheckOutcome(0, "", "high", true)
	if conclusion != "success" {
		t.Fatalf("no findings should pass, got %q", conclusion)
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
