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

	actionable := remediationActionsAllowed(findings)

	var remediation store.Remediation
	actionURL := ""
	copyFixURL := ""
	if actionable {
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
			actionURL, copyFixURL = w.remediationLinks(remediation.ID)
		}
	} else if err := w.st.CancelOfferedRemediations(ctx, payload.RepositoryID, payload.Number, "Superseded because the latest revision has no medium-or-higher findings"); err != nil {
		log.Warn("cancel previous remediation offers failed", "error", err)
	}

	consoleURL := strings.TrimRight(w.opts.PublicURL, "/") + "/#findings"
	if remediation.ID != "" {
		consoleURL = strings.TrimRight(w.opts.PublicURL, "/") + "/#remediations"
	}
	data := commentDataFromScan(payload, findings, remediation, actionURL, copyFixURL, consoleURL)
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

	title := payload.Title
	htmlURL := payload.HTMLURL
	author := payload.Author
	state := strings.ToLower(strings.TrimSpace(payload.State))
	draft := payload.Draft
	if title == "" || htmlURL == "" || author == "" || state == "" {
		if pr, prErr := w.opts.GitHub.GetPullRequest(ctx, payload.Owner, payload.Repo, payload.Number, token); prErr == nil {
			if title == "" {
				title = pr.Title
			}
			if htmlURL == "" {
				htmlURL = pr.HTMLURL
			}
			if author == "" {
				author = pr.User.Login
			}
			if state == "" {
				state = strings.ToLower(strings.TrimSpace(pr.State))
				if pr.Merged {
					state = "merged"
				}
			}
			draft = draft || pr.Draft
		} else {
			log.Warn("load pull request metadata failed", "error", prErr)
		}
	}
	if title == "" {
		title = fmt.Sprintf("Pull request #%d", payload.Number)
	}
	if htmlURL == "" {
		htmlURL = fmt.Sprintf("https://github.com/%s/%s/pull/%d", payload.Owner, payload.Repo, payload.Number)
	}
	if state == "" {
		state = "open"
	}
	critical, high, medium, low, informational, highest := summarizePullRequestFindings(findings)
	if err := w.st.UpsertPullRequestReview(ctx, store.PullRequestReviewRecord{
		OrganizationID:     payload.OrganizationID,
		RepositoryID:       payload.RepositoryID,
		Number:             payload.Number,
		Title:              title,
		HTMLURL:            htmlURL,
		Author:             author,
		HeadRef:            payload.HeadRef,
		BaseRef:            payload.BaseRef,
		HeadRevision:       payload.HeadSHA,
		State:              state,
		Draft:              draft,
		CommentID:          comment.ID,
		CommentURL:         comment.HTMLURL,
		CommentBody:        body,
		ScanRunID:          scanRunID,
		RemediationID:      remediation.ID,
		FindingsCount:      len(findings),
		CriticalCount:      critical,
		HighCount:          high,
		MediumCount:        medium,
		LowCount:           low,
		InformationalCount: informational,
		HighestSeverity:    highest,
		Actionable:         actionable,
	}); err != nil {
		log.Warn("record pull request review failed", "error", err)
	}

	_ = w.st.RecordAuditEvent(ctx, payload.OrganizationID, "worker", "pr_comment.published", payload.RepositoryID, map[string]any{
		"pull_request_number": payload.Number,
		"head_revision":       payload.HeadSHA,
		"findings_count":      len(findings),
		"comment_url":         comment.HTMLURL,
		"remediation_id":      remediation.ID,
	})
}

// remediationActionsAllowed reports whether a scan has at least one medium,
// high, or critical finding. Low, informational, and unknown findings are
// comment-only.
func remediationActionsAllowed(findings []store.ScanRunFinding) bool {
	maxSeverity := ""
	for _, finding := range findings {
		maxSeverity = higherSeverity(maxSeverity, finding.Severity)
	}
	return len(findings) > 0 && severityRank(maxSeverity) >= severityRank("medium")
}

func summarizePullRequestFindings(findings []store.ScanRunFinding) (critical, high, medium, low, informational int, highest string) {
	for _, finding := range findings {
		switch strings.ToLower(strings.TrimSpace(finding.Severity)) {
		case "critical":
			critical++
		case "high":
			high++
		case "medium", "moderate":
			medium++
		case "low":
			low++
		case "informational", "info":
			informational++
		}
	}
	switch {
	case critical > 0:
		highest = "critical"
	case high > 0:
		highest = "high"
	case medium > 0:
		highest = "medium"
	case low > 0:
		highest = "low"
	case informational > 0:
		highest = "informational"
	}
	return critical, high, medium, low, informational, highest
}

func (w *worker) remediationLinks(remediationID string) (string, string) {
	key := w.cfg.LinkSigningKey()
	if key == "" || remediationID == "" {
		return "", ""
	}
	token, err := remediate.SignActionToken(key, remediationID, time.Now().UTC().Add(remediate.ActionTokenTTL))
	if err != nil {
		return "", ""
	}
	base := fmt.Sprintf("%s/api/v1/remediations/%s", strings.TrimRight(w.opts.PublicURL, "/"), remediationID)
	return base + "/action?token=" + token, base + "/copy-fix?token=" + token
}

func commentDataFromScan(payload jobs.ScanPullRequest, findings []store.ScanRunFinding, remediation store.Remediation, actionURL, copyFixURL, consoleURL string) remediate.CommentData {
	data := remediate.CommentData{
		RepositoryName:       payload.Owner + "/" + payload.Repo,
		PullRequestNumber:    payload.Number,
		HeadRevision:         payload.HeadSHA,
		RemediationID:        remediation.ID,
		RemediationStatus:    remediation.Status,
		ActionURL:            actionURL,
		CopyFixURL:           copyFixURL,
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

func commentDataFromRemediation(remediation store.Remediation, actionURL, copyFixURL, consoleURL string) remediate.CommentData {
	data := remediate.CommentData{
		RepositoryName:       remediation.RepositoryName,
		PullRequestNumber:    remediation.PullRequestNumber,
		HeadRevision:         remediation.HeadRevision,
		RemediationID:        remediation.ID,
		RemediationStatus:    remediation.Status,
		ActionURL:            actionURL,
		CopyFixURL:           copyFixURL,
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
	copyFixURL := ""
	if remediation.Status == "offered" {
		actionURL, copyFixURL = w.remediationLinks(remediation.ID)
	}
	body := remediate.RenderComment(commentDataFromRemediation(remediation, actionURL, copyFixURL, consoleURL))
	comment, err := w.opts.GitHub.UpsertIssueComment(ctx, owner, repo, remediation.PullRequestNumber, token, remediate.PRCommentMarker, body)
	if err != nil {
		log.Warn("update pull request comment failed", "error", err)
		return
	}
	if remediation.ID != "" {
		_ = w.st.UpdateRemediationComment(ctx, remediation.ID, comment.ID, comment.HTMLURL, body)
	}
	_ = w.st.UpdatePullRequestReviewComment(ctx, remediation.RepositoryID, remediation.PullRequestNumber, comment.ID, comment.HTMLURL, body)
}
