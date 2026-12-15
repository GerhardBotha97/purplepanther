package worker

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/purplepanther/purplepanther/internal/jobs"
	"github.com/purplepanther/purplepanther/internal/remediate"
	"github.com/purplepanther/purplepanther/internal/store"
)

// publishPRComment posts or refreshes the managed pull request security
// comment and records a Fix now offer in the console.
func (w *worker) publishPRComment(ctx context.Context, log *slog.Logger, payload jobs.ScanPullRequest, scanRunID, token string) {
	findings, err := w.st.ListScanRunFindings(ctx, scanRunID)
	if err != nil {
		log.Error("load scan findings for PR comment failed", "error", err)
		return
	}

	var remediation store.Remediation
	actionURL := ""
	if len(findings) > 0 {
		items := make([]store.RemediationItem, 0, len(findings))
		for _, finding := range findings {
			items = append(items, store.RemediationItem{
				FindingID: finding.ID,
				Engine:    finding.Engine,
				Title:     finding.Title,
				Severity:  finding.Severity,
				Path:      finding.Path,
				StartLine: finding.StartLine,
				Status:    "pending",
			})
		}
		summary := fmt.Sprintf("%d findings on pull request #%d", len(findings), payload.Number)
		remediation, err = w.st.UpsertRemediationOffer(ctx, store.RemediationOfferInput{
			OrganizationID:    payload.OrganizationID,
			RepositoryID:      payload.RepositoryID,
			ScanRunID:         scanRunID,
			PullRequestNumber: payload.Number,
			HeadRevision:      payload.HeadSHA,
			BaseRevision:      payload.BaseSHA,
			HeadRef:           payload.HeadRef,
			BaseRef:           payload.BaseRef,
			Summary:           summary,
			Items:             items,
		})
		if err != nil {
			log.Error("record remediation offer failed", "error", err)
			return
		}
		if remediation.Status == "offered" {
			actionURL = w.remediationActionURL(remediation.ID)
		}
	}

	consoleURL := strings.TrimRight(w.opts.PublicURL, "/") + "/#remediations"
	if len(findings) == 0 {
		consoleURL = strings.TrimRight(w.opts.PublicURL, "/") + "/#findings"
	}
	data := commentDataFromScan(payload, findings, remediation, actionURL, consoleURL)
	body := remediate.RenderComment(data)
	comment, err := w.opts.GitHub.UpsertIssueComment(ctx, payload.Owner, payload.Repo, payload.Number, token, remediate.PRCommentMarker, body)
	if err != nil {
		log.Error("publish pull request comment failed", "error", err)
		_ = w.st.RecordAuditEvent(ctx, payload.OrganizationID, "worker", "pr_comment.failed", payload.RepositoryID, map[string]any{
			"pull_request_number": payload.Number,
			"head_revision":       payload.HeadSHA,
			"error":               err.Error(),
		})
		return
	}
	if remediation.ID != "" {
		if err := w.st.UpdateRemediationComment(ctx, remediation.ID, comment.ID, comment.HTMLURL, body); err != nil {
			log.Warn("record remediation comment failed", "error", err)
		}
	}
	_ = w.st.RecordAuditEvent(ctx, payload.OrganizationID, "worker", "pr_comment.published", payload.RepositoryID, map[string]any{
		"pull_request_number": payload.Number,
		"head_revision":       payload.HeadSHA,
		"findings_count":      len(findings),
		"comment_url":         comment.HTMLURL,
		"remediation_id":      remediation.ID,
	})
}

func (w *worker) remediationActionURL(remediationID string) string {
	key := w.cfg.LinkSigningKey()
	if key == "" || remediationID == "" {
		return ""
	}
	token, err := remediate.SignActionToken(key, remediationID, time.Now().UTC().Add(remediate.ActionTokenTTL))
	if err != nil {
		return ""
	}
	return fmt.Sprintf("%s/api/v1/remediations/%s/action?token=%s", strings.TrimRight(w.opts.PublicURL, "/"), remediationID, token)
}

func commentDataFromScan(payload jobs.ScanPullRequest, findings []store.ScanRunFinding, remediation store.Remediation, actionURL, consoleURL string) remediate.CommentData {
	data := remediate.CommentData{
		RepositoryName:       payload.Owner + "/" + payload.Repo,
		PullRequestNumber:    payload.Number,
		HeadRevision:         payload.HeadSHA,
		RemediationID:        remediation.ID,
		RemediationStatus:    remediation.Status,
		ActionURL:            actionURL,
		ConsoleURL:           consoleURL,
		FixPullRequestURL:    remediation.FixPullRequestURL,
		FixPullRequestNumber: remediation.FixPullRequestNumber,
		FixedCount:           remediation.FixedCount,
		ManualCount:          remediation.ManualCount,
		Error:                remediation.Error,
		UpdatedAt:            time.Now().UTC(),
	}
	for _, finding := range findings {
		data.Findings = append(data.Findings, remediate.CommentFinding{
			Engine:    finding.Engine,
			Title:     finding.Title,
			Severity:  finding.Severity,
			Path:      finding.Path,
			StartLine: finding.StartLine,
			EndLine:   finding.EndLine,
		})
	}
	return data
}

func commentDataFromRemediation(remediation store.Remediation, actionURL, consoleURL string) remediate.CommentData {
	data := remediate.CommentData{
		RepositoryName:       remediation.RepositoryName,
		PullRequestNumber:    remediation.PullRequestNumber,
		HeadRevision:         remediation.HeadRevision,
		RemediationID:        remediation.ID,
		RemediationStatus:    remediation.Status,
		ActionURL:            actionURL,
		ConsoleURL:           consoleURL,
		FixPullRequestURL:    remediation.FixPullRequestURL,
		FixPullRequestNumber: remediation.FixPullRequestNumber,
		FixedCount:           remediation.FixedCount,
		ManualCount:          remediation.ManualCount,
		Error:                remediation.Error,
		UpdatedAt:            time.Now().UTC(),
	}
	for _, item := range remediation.Items {
		data.Findings = append(data.Findings, remediate.CommentFinding{
			Engine:    item.Engine,
			Title:     item.Title,
			Severity:  item.Severity,
			Path:      item.Path,
			StartLine: item.StartLine,
		})
	}
	return data
}

// refreshPRComment updates the managed comment after a remediation state
// change. Failures are logged and do not fail the remediation job.
func (w *worker) refreshPRComment(ctx context.Context, log *slog.Logger, remediation store.Remediation, owner, repo, token string) {
	if w.opts.GitHub == nil || remediation.PullRequestNumber == 0 {
		return
	}
	consoleURL := strings.TrimRight(w.opts.PublicURL, "/") + "/#remediations"
	actionURL := ""
	if remediation.Status == "offered" {
		actionURL = w.remediationActionURL(remediation.ID)
	}
	body := remediate.RenderComment(commentDataFromRemediation(remediation, actionURL, consoleURL))
	comment, err := w.opts.GitHub.UpsertIssueComment(ctx, owner, repo, remediation.PullRequestNumber, token, remediate.PRCommentMarker, body)
	if err != nil {
		log.Warn("update pull request comment failed", "error", err)
		return
	}
	if remediation.ID != "" {
		_ = w.st.UpdateRemediationComment(ctx, remediation.ID, comment.ID, comment.HTMLURL, body)
	}
}
