package aisast

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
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
	report := EvalReport{Cases: []EvalCaseResult{}}
	for _, testCase := range corpus.Cases {
		repoPath := resolvePath(baseDir, testCase.Repo)
		diffPath := resolvePath(baseDir, testCase.Diff)
		diff, err := os.ReadFile(diffPath)
		if err != nil {
			return EvalReport{}, fmt.Errorf("read diff for %s: %w", testCase.ID, err)
		}
		result, err := analyzer.Analyze(ctx, Request{
			RepoRoot: repoPath,
			Revision: testCase.ID,
			Diff:     string(diff),
		})
		if err != nil {
			return EvalReport{}, fmt.Errorf("analyze %s: %w", testCase.ID, err)
		}

		caseResult := EvalCaseResult{
			ID:             testCase.ID,
			Expected:       len(testCase.Expected),
			Found:          len(result.Findings),
			InvalidAnchors: result.InvalidAnchors,
			DuplicateCount: result.Duplicates,
			Limitations:    result.Limitations,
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

		report.Cases = append(report.Cases, caseResult)
		report.Expected += caseResult.Expected
		report.Found += caseResult.Found
		report.TruePositives += caseResult.TruePositives
		report.FalsePositives += caseResult.FalsePositives
		report.FalseNegatives += caseResult.FalseNegatives
		report.InputTokens += result.InputTokens
		report.OutputTokens += result.OutputTokens
	}

	if report.Expected > 0 {
		report.Recall = float64(report.TruePositives) / float64(report.Expected)
	}
	if report.Found > 0 {
		report.Precision = float64(report.TruePositives) / float64(report.Found)
	}
	return report, nil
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
