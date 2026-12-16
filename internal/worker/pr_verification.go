package worker

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/purplepanther/purplepanther/internal/github"
	"github.com/purplepanther/purplepanther/internal/jobs"
	"github.com/purplepanther/purplepanther/internal/verify"
)

// runPullRequestVerification executes operator-configured verification tests
// against the pull request head workspace with the base revision as baseline.
// It is independent of Fix now remediation and publishes a dedicated GitHub
// check when the repository has verification projects configured.
func (w *worker) runPullRequestVerification(ctx context.Context, log *slog.Logger, payload jobs.ScanPullRequest, token, scanRunID string, coverage map[string]any, candidateWorkspace string) *verify.Run {
	cfg, err := w.st.GetVerificationConfig(ctx, payload.RepositoryID)
	if err != nil {
		log.Warn("load verification config for pull request failed", "error", err)
		return nil
	}
	if !cfg.Enabled || len(cfg.Projects) == 0 {
		return nil
	}

	checkName := strings.TrimSpace(w.opts.VerificationCheckName)
	if checkName == "" {
		checkName = "PurplePanther Verification"
	}
	externalID := fmt.Sprintf("purplepanther:pr:%s:%d:%s:verification", payload.Owner+"/"+payload.Repo, payload.Number, payload.HeadSHA)
	detailsURL := strings.TrimRight(w.opts.PublicURL, "/") + "/#remediations"
	checkID := int64(0)
	if w.opts.GitHub != nil {
		checkID, err = w.opts.GitHub.EnsureCheckRun(ctx, payload.Owner, payload.Repo, token, github.CheckRunRequest{
			Name:       checkName,
			HeadSHA:    payload.HeadSHA,
			DetailsURL: detailsURL,
			ExternalID: externalID,
			Status:     "in_progress",
			StartedAt:  time.Now().UTC().Format(time.RFC3339),
			Output: &github.CheckOutput{
				Title:   checkName,
				Summary: "Running repository verification tests against the pull request revision...",
			},
		})
		if err != nil {
			log.Error("ensure verification check failed", "error", err)
			checkID = 0
		}
	}

	finish := func(status, summary string, result verify.Result) *verify.Run {
		run, saveErr := w.st.SavePRVerificationRun(ctx, payload.OrganizationID, payload.RepositoryID, scanRunID, payload.BaseSHA, payload.HeadSHA, status, summary, result)
		if saveErr != nil {
			log.Error("save pull request verification run failed", "error", saveErr)
		}
		if coverage != nil {
			entry := map[string]any{"status": status, "summary": summary}
			if run.ID != "" {
				entry["verification_id"] = run.ID
			}
			coverage["verification"] = entry
		}
		if checkID != 0 && saveErr == nil {
			_ = w.finishCheck(ctx, log, payload, token, checkID, verificationCheckConclusion(status), checkName, summary, nil)
		} else if checkID != 0 {
			_ = w.finishCheck(ctx, log, payload, token, checkID, "failure", checkName, "Verification result could not be recorded: "+saveErr.Error(), nil)
		}
		if run.ID != "" {
			return &run
		}
		return nil
	}

	if w.opts.Verifier == nil {
		summary := "Verification runner is not configured; repository verification projects were not executed."
		return finish("error", summary, verify.Result{Status: "error", Error: summary})
	}
	if strings.TrimSpace(payload.BaseSHA) == "" {
		summary := "Base revision is unknown; baseline verification could not run."
		return finish("error", summary, verify.Result{Status: "error", Error: summary})
	}
	baselineWorkspace := filepath.Join(w.opts.WorkspaceDir, "verify-base-"+scanRunID)
	defer os.RemoveAll(baselineWorkspace)
	if err := w.fetchRevisionWorkspace(ctx, payload.Owner, payload.Repo, payload.BaseSHA, token, baselineWorkspace); err != nil {
		summary := "Baseline workspace could not be fetched: " + err.Error()
		return finish("error", summary, verify.Result{Status: "error", Error: summary})
	}
	runnerResult, err := w.opts.Verifier.Verify(ctx, verify.Spec{
		ScanRunID:    scanRunID,
		Repository:   payload.Owner + "/" + payload.Repo,
		BaseRevision: payload.BaseSHA,
		HeadRevision: payload.HeadSHA,
		Projects:     cfg.Projects,
	}, baselineWorkspace, candidateWorkspace)
	if err != nil {
		summary := "Verification runner request failed: " + err.Error()
		return finish("error", summary, verify.Result{Status: "error", Error: summary})
	}
	status := runnerResult.Status
	switch status {
	case "passed", "failed", "baseline_failed", "error":
	default:
		status = "error"
	}
	summary := runnerResult.Summary
	if summary == "" {
		summary = verify.Summarize(runnerResult)
	}
	log.Info("pull request verification complete", "status", status, "summary", summary)
	return finish(status, summary, runnerResult)
}

func verificationCheckConclusion(status string) string {
	switch status {
	case "passed":
		return "success"
	case "failed", "error":
		return "failure"
	case "baseline_failed":
		return "neutral"
	default:
		return "neutral"
	}
}
