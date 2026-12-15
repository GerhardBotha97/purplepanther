package worker

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/purplepanther/purplepanther/internal/aisast"
	"github.com/purplepanther/purplepanther/internal/remediate"
	"github.com/purplepanther/purplepanther/internal/store"
)

const maxSASTRemediationFixes = 10

// sastRemediationFixer builds the model-backed fixer used for AI SAST findings
// in one remediation job. Deterministic fixes still run when no model is
// configured or when a model-generated patch is rejected.
func (w *worker) sastRemediationFixer(ctx context.Context, log *slog.Logger, rm store.Remediation, workspace string) remediate.SASTFixer {
	runtime := w.aiRuntime(ctx, rm.OrganizationID)
	if runtime == nil {
		return nil
	}
	attempts := 0
	return func(finding remediate.Finding) (bool, string, []string, error) {
		if finding.Engine != "ai_sast" {
			return false, "", nil, nil
		}
		if finding.Path == "" || finding.StartLine <= 0 {
			return false, "AI SAST finding has no valid file anchor; manual fix required.", nil, nil
		}
		if attempts >= maxSASTRemediationFixes {
			return false, fmt.Sprintf("AI remediation budget reached (%d findings); review this finding manually.", maxSASTRemediationFixes), nil, nil
		}
		attempts++

		aiFinding := aisast.Finding{
			Title:          finding.Title,
			Description:    finding.Description,
			CWE:            finding.CWE,
			Severity:       finding.Severity,
			Path:           finding.Path,
			StartLine:      finding.StartLine,
			EndLine:        finding.EndLine,
			Evidence:       evidenceString(finding.Evidence, "evidence"),
			Exploitability: evidenceString(finding.Evidence, "exploitability"),
			Remediation:    evidenceString(finding.Evidence, "remediation"),
		}
		if aiFinding.EndLine <= 0 {
			aiFinding.EndLine = aiFinding.StartLine
		}

		runID := ""
		if rm.ScanRunID != "" {
			id, err := w.st.CreateAIRun(ctx, rm.ScanRunID, runtime.Provider, runtime.Model, "sast-remediation", "v1", "")
			if err != nil {
				log.Warn("create SAST remediation AI run failed", "error", err)
			} else {
				runID = id
			}
		}
		plan, inputTokens, outputTokens, err := runtime.Analyzer.GenerateFix(ctx, workspace, aiFinding)
		if runID != "" {
			status := "succeeded"
			message := ""
			if err != nil {
				status = "failed"
				message = err.Error()
			}
			_ = w.st.FinishAIRun(ctx, runID, status, message, inputTokens, outputTokens, w.aiCost(inputTokens, outputTokens))
		}
		if err != nil {
			log.Warn("SAST remediation model call failed", "path", finding.Path, "error", err)
			return false, "AI fix generation failed: " + err.Error(), nil, nil
		}
		changedPath, err := aisast.ApplyFixPlan(workspace, plan)
		if err != nil {
			log.Warn("SAST remediation plan rejected", "path", finding.Path, "error", err)
			return false, "AI-generated fix was rejected: " + err.Error(), nil, nil
		}
		summary := plan.Summary
		if summary == "" {
			summary = "model-generated patch applied"
		}
		log.Info("SAST remediation fix applied", "path", changedPath, "provider", runtime.Provider, "model", runtime.Model)
		return true, "AI-generated fix applied: " + summary, []string{changedPath}, nil
	}
}

func evidenceString(evidence map[string]any, key string) string {
	if evidence == nil {
		return ""
	}
	value, ok := evidence[key]
	if !ok {
		return ""
	}
	if text, ok := value.(string); ok {
		return text
	}
	return fmt.Sprint(value)
}
