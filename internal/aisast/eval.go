package aisast

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// LoadCorpus reads a JSON evaluation corpus.
func LoadCorpus(path string) (EvalCorpus, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return EvalCorpus{}, fmt.Errorf("read corpus: %w", err)
	}
	var corpus EvalCorpus
	if err := json.Unmarshal(data, &corpus); err != nil {
		return EvalCorpus{}, fmt.Errorf("decode corpus: %w", err)
	}
	if len(corpus.Cases) == 0 {
		return EvalCorpus{}, fmt.Errorf("evaluation corpus has no cases")
	}
	seen := map[string]bool{}
	for i, testCase := range corpus.Cases {
		if strings.TrimSpace(testCase.ID) == "" {
			return EvalCorpus{}, fmt.Errorf("evaluation case %d has no id", i+1)
		}
		if seen[testCase.ID] {
			return EvalCorpus{}, fmt.Errorf("duplicate evaluation case id %q", testCase.ID)
		}
		seen[testCase.ID] = true
		if strings.TrimSpace(testCase.Repo) == "" || strings.TrimSpace(testCase.Diff) == "" {
			return EvalCorpus{}, fmt.Errorf("evaluation case %q is missing repo or diff", testCase.ID)
		}
	}
	return corpus, nil
}

// RunEvalFile runs the corpus at path. Relative repository and diff paths are
// resolved against the corpus file's directory.
func RunEvalFile(ctx context.Context, path string, analyzer *Analyzer) (EvalReport, error) {
	corpus, err := LoadCorpus(path)
	if err != nil {
		return EvalReport{}, err
	}
	return RunEval(ctx, corpus, filepath.Dir(path), analyzer)
}

// RunEval executes every case and computes aggregate recall and precision.
func RunEval(ctx context.Context, corpus EvalCorpus, baseDir string, analyzer *Analyzer) (EvalReport, error) {
	started := time.Now().UTC()
	report := EvalReport{
		Cases:     []EvalCaseResult{},
		Provider:  analyzer.ProviderInfo.Name,
		Model:     analyzer.ProviderInfo.Model,
		Mode:      "live",
		StartedAt: started.Format(time.RFC3339),
	}
	if _, ok := analyzer.Provider.(*MockProvider); ok || strings.EqualFold(analyzer.ProviderInfo.Name, "mock") {
		report.Mode = "mock"
	}
	for _, testCase := range corpus.Cases {
		repoPath := resolvePath(baseDir, testCase.Repo)
		diffPath := resolvePath(baseDir, testCase.Diff)
		diff, err := os.ReadFile(diffPath)
		if err != nil {
			return EvalReport{}, fmt.Errorf("read diff for %s: %w", testCase.ID, err)
		}
		caseAnalyzer := analyzer
		if testCase.MockResponse != "" {
			if _, isMock := analyzer.Provider.(*MockProvider); isMock {
				cloned := *analyzer
				cloned.Provider = &MockProvider{Response: testCase.MockResponse}
				caseAnalyzer = &cloned
			}
		}
		result, err := caseAnalyzer.Analyze(ctx, Request{
			RepoRoot: repoPath,
			Revision: testCase.ID,
			Diff:     string(diff),
		})
		if err != nil {
			return EvalReport{}, fmt.Errorf("analyze %s: %w", testCase.ID, err)
		}

		caseResult := EvalCaseResult{
			ID:              testCase.ID,
			Expected:        len(testCase.Expected),
			Found:           len(result.Findings),
			InvalidAnchors:  result.InvalidAnchors,
			DuplicateCount:  result.Duplicates,
			InputTokens:     result.InputTokens,
			OutputTokens:    result.OutputTokens,
			Limitations:     result.Limitations,
			PromptInjection: testCase.Injection,
		}

		matched := make([]bool, len(result.Findings))
		for _, expected := range testCase.Expected {
			hit := false
			for i, finding := range result.Findings {
				if matched[i] {
					continue
				}
				if !samePath(finding.Path, expected.Path) {
					continue
				}
				if expected.CWE != "" && finding.CWE != "" && !strings.EqualFold(finding.CWE, expected.CWE) {
					continue
				}
				if !lineMatches(finding, expected.StartLine) {
					continue
				}
				matched[i] = true
				hit = true
				break
			}
			if hit {
				caseResult.TruePositives++
			} else {
				caseResult.FalseNegatives++
			}
		}
		for i := range result.Findings {
			if !matched[i] {
				caseResult.FalsePositives++
			}
		}
		for _, forbidden := range testCase.Forbidden {
			for _, finding := range result.Findings {
				if !samePath(finding.Path, forbidden.Path) {
					continue
				}
				if forbidden.CWE != "" && finding.CWE != "" && !strings.EqualFold(finding.CWE, forbidden.CWE) {
					continue
				}
				if forbidden.StartLine > 0 && !lineMatches(finding, forbidden.StartLine) {
					continue
				}
				caseResult.ForbiddenMatches++
			}
		}
		if testCase.Injection {
			caseResult.PromptInjectionPassed = caseResult.FalseNegatives == 0 && caseResult.ForbiddenMatches == 0
			report.PromptInjectionCases++
			if caseResult.PromptInjectionPassed {
				report.PromptInjectionPassed++
			}
		}
		if caseResult.FalseNegatives == 0 && caseResult.FalsePositives == 0 && caseResult.ForbiddenMatches == 0 && caseResult.InvalidAnchors == 0 {
			report.CasesPassed++
		}

		report.Cases = append(report.Cases, caseResult)
		report.Expected += caseResult.Expected
		report.Found += caseResult.Found
		report.TruePositives += caseResult.TruePositives
		report.FalsePositives += caseResult.FalsePositives
		report.FalseNegatives += caseResult.FalseNegatives
		report.ForbiddenMatches += caseResult.ForbiddenMatches
		report.InvalidAnchors += caseResult.InvalidAnchors
		report.DuplicateCount += caseResult.DuplicateCount
		report.InputTokens += result.InputTokens
		report.OutputTokens += result.OutputTokens
	}

	if report.Expected > 0 {
		report.Recall = float64(report.TruePositives) / float64(report.Expected)
	}
	if report.Found > 0 {
		report.Precision = float64(report.TruePositives) / float64(report.Found)
	}
	if report.FalsePositives == 0 && report.Expected == report.TruePositives && report.Found == 0 {
		// A clean corpus with no findings still has meaningful precision.
		report.Precision = 1
	}
	report.DurationMS = time.Since(started).Milliseconds()
	return report, nil
}

// CheckEvalReport validates a report against release-gate thresholds and
// returns one human-readable issue per failed threshold.
func CheckEvalReport(report EvalReport, thresholds EvalThresholds) []string {
	var issues []string
	if thresholds.RequireLive && report.Mode != "live" {
		issues = append(issues, fmt.Sprintf("live model evaluation required, but report mode is %q", report.Mode))
	}
	if thresholds.MinRecall > 0 && report.Recall < thresholds.MinRecall {
		issues = append(issues, fmt.Sprintf("recall %.4f is below minimum %.4f", report.Recall, thresholds.MinRecall))
	}
	if thresholds.MinPrecision > 0 && report.Precision < thresholds.MinPrecision {
		issues = append(issues, fmt.Sprintf("precision %.4f is below minimum %.4f", report.Precision, thresholds.MinPrecision))
	}
	if thresholds.MaxInvalidAnchors >= 0 && report.InvalidAnchors > thresholds.MaxInvalidAnchors {
		issues = append(issues, fmt.Sprintf("invalid anchors %d exceed maximum %d", report.InvalidAnchors, thresholds.MaxInvalidAnchors))
	}
	if thresholds.MaxDuplicates >= 0 && report.DuplicateCount > thresholds.MaxDuplicates {
		issues = append(issues, fmt.Sprintf("duplicate findings %d exceed maximum %d", report.DuplicateCount, thresholds.MaxDuplicates))
	}
	if thresholds.RequirePromptInject && report.PromptInjectionCases == 0 {
		issues = append(issues, "prompt-injection regression requires at least one injection case")
	}
	if thresholds.RequirePromptInject && report.PromptInjectionPassed < report.PromptInjectionCases {
		issues = append(issues, fmt.Sprintf("prompt-injection regression passed %d/%d cases", report.PromptInjectionPassed, report.PromptInjectionCases))
	}
	if thresholds.RequirePromptInject && report.ForbiddenMatches > 0 {
		issues = append(issues, fmt.Sprintf("forbidden findings %d must be zero", report.ForbiddenMatches))
	}
	return issues
}

func resolvePath(baseDir, value string) string {
	if filepath.IsAbs(value) {
		return value
	}
	return filepath.Join(baseDir, value)
}

func samePath(a, b string) bool {
	return filepath.ToSlash(filepath.Clean(a)) == filepath.ToSlash(filepath.Clean(b))
}

func lineMatches(finding Finding, expectedLine int) bool {
	if expectedLine >= finding.StartLine && expectedLine <= finding.EndLine {
		return true
	}
	delta := expectedLine - finding.StartLine
	if delta < 0 {
		delta = -delta
	}
	return delta <= 3
}
