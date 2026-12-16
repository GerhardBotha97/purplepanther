package worker

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"time"

	"github.com/purplepanther/purplepanther/internal/github"
	"github.com/purplepanther/purplepanther/internal/store"
)

type prCommentOutboxPayload struct {
	OrganizationID     string `json:"organization_id"`
	RepositoryID       string `json:"repository_id"`
	Owner              string `json:"owner"`
	Repo               string `json:"repo"`
	InstallationID     int64  `json:"installation_id"`
	Number             int    `json:"number"`
	HeadSHA            string `json:"head_sha"`
	Marker             string `json:"marker"`
	Body               string `json:"body"`
	RemediationID      string `json:"remediation_id,omitempty"`
	ScanRunID          string `json:"scan_run_id,omitempty"`
	Title              string `json:"title,omitempty"`
	HTMLURL            string `json:"html_url,omitempty"`
	Author             string `json:"author,omitempty"`
	HeadRef            string `json:"head_ref,omitempty"`
	BaseRef            string `json:"base_ref,omitempty"`
	HeadRepoFull       string `json:"head_repo_full_name,omitempty"`
	State              string `json:"state,omitempty"`
	Draft              bool   `json:"draft"`
	Actionable         bool   `json:"actionable"`
	FindingsCount      int    `json:"findings_count"`
	CriticalCount      int    `json:"critical_count"`
	HighCount          int    `json:"high_count"`
	MediumCount        int    `json:"medium_count"`
	LowCount           int    `json:"low_count"`
	InformationalCount int    `json:"informational_count"`
	HighestSeverity    string `json:"highest_severity,omitempty"`
}

func (w *worker) drainOutbox(ctx context.Context, log *slog.Logger) {
	if w.opts.GitHub == nil {
		return
	}
	messages, err := w.st.ClaimOutbox(ctx, 10, 2*time.Minute)
	if err != nil {
		log.Error("claim outbox failed", "error", err)
		return
	}
	for _, msg := range messages {
		var publishErr error
		switch msg.Topic {
		case "github.check_run":
			publishErr = w.publishCheckRunOutbox(ctx, msg)
		case "github.pr_comment":
			publishErr = w.publishPRCommentOutbox(ctx, log, msg)
		case "github.pr_comment_refresh":
			publishErr = w.publishPRCommentRefreshOutbox(ctx, log, msg)
		default:
			publishErr = fmt.Errorf("unknown outbox topic %q", msg.Topic)
		}
		if publishErr != nil {
			log.Warn("outbox delivery failed", "topic", msg.Topic, "message_id", msg.ID, "error", publishErr)
			if failErr := w.st.FailOutbox(ctx, msg.ID, msg.Attempts, publishErr.Error()); failErr != nil {
				log.Error("record outbox failure failed", "message_id", msg.ID, "error", failErr)
			}
			continue
		}
		if err := w.st.CompleteOutbox(ctx, msg.ID, msg.Attempts); err != nil {
			log.Error("complete outbox failed", "message_id", msg.ID, "error", err)
		}
	}
}

type checkRunOutboxPayload struct {
	InstallationID int64                  `json:"installation_id"`
	Owner          string                 `json:"owner"`
	Repo           string                 `json:"repo"`
	CheckID        int64                  `json:"check_id"`
	Request        github.CheckRunRequest `json:"request"`
}

func (w *worker) publishCheckRunOutbox(ctx context.Context, msg store.OutboxMessage) error {
	var payload checkRunOutboxPayload
	if err := json.Unmarshal(msg.Payload, &payload); err != nil {
		return fmt.Errorf("decode check run payload: %w", err)
	}
	token, _, err := w.opts.GitHub.InstallationToken(ctx, payload.InstallationID)
	if err != nil {
		return fmt.Errorf("get installation token: %w", err)
	}
	if err := w.opts.GitHub.UpdateCheckRun(ctx, payload.Owner, payload.Repo, payload.CheckID, token, payload.Request); err != nil {
		return fmt.Errorf("update check run: %w", err)
	}
	return nil
}

type prCommentRefreshOutboxPayload struct {
	InstallationID int64  `json:"installation_id"`
	Owner          string `json:"owner"`
	Repo           string `json:"repo"`
	Number         int    `json:"number"`
	RemediationID  string `json:"remediation_id"`
	RepositoryID   string `json:"repository_id"`
	Body           string `json:"body"`
	Marker         string `json:"marker"`
}

func (w *worker) publishPRCommentRefreshOutbox(ctx context.Context, log *slog.Logger, msg store.OutboxMessage) error {
	var payload prCommentRefreshOutboxPayload
	if err := json.Unmarshal(msg.Payload, &payload); err != nil {
		return fmt.Errorf("decode pr comment refresh payload: %w", err)
	}
	token, _, err := w.opts.GitHub.InstallationToken(ctx, payload.InstallationID)
	if err != nil {
		return fmt.Errorf("get installation token: %w", err)
	}
	comment, err := w.opts.GitHub.UpsertIssueComment(ctx, payload.Owner, payload.Repo, payload.Number, token, payload.Marker, payload.Body)
	if err != nil {
		return fmt.Errorf("refresh pull request comment: %w", err)
	}
	if payload.RemediationID != "" {
		if err := w.st.UpdateRemediationComment(ctx, payload.RemediationID, comment.ID, comment.HTMLURL, payload.Body); err != nil {
			log.Warn("record remediation comment failed", "error", err)
		}
	}
	_ = w.st.UpdatePullRequestReviewComment(ctx, payload.RepositoryID, payload.Number, comment.ID, comment.HTMLURL, payload.Body)
	return nil
}

func (w *worker) publishPRCommentOutbox(ctx context.Context, log *slog.Logger, msg store.OutboxMessage) error {
	var payload prCommentOutboxPayload
	if err := json.Unmarshal(msg.Payload, &payload); err != nil {
		return fmt.Errorf("decode pr comment outbox payload: %w", err)
	}
	token, _, err := w.opts.GitHub.InstallationToken(ctx, payload.InstallationID)
	if err != nil {
		return fmt.Errorf("get installation token: %w", err)
	}
	comment, err := w.opts.GitHub.UpsertIssueComment(ctx, payload.Owner, payload.Repo, payload.Number, token, payload.Marker, payload.Body)
	if err != nil {
		return fmt.Errorf("publish pull request comment: %w", err)
	}
	if payload.RemediationID != "" {
		if err := w.st.UpdateRemediationComment(ctx, payload.RemediationID, comment.ID, comment.HTMLURL, payload.Body); err != nil {
			log.Warn("record remediation comment failed", "error", err)
		}
	}
	if payload.ScanRunID != "" || payload.Title != "" {
		if err := w.st.UpsertPullRequestReview(ctx, store.PullRequestReviewRecord{
			OrganizationID: payload.OrganizationID, RepositoryID: payload.RepositoryID,
			Number: payload.Number, Title: payload.Title, HTMLURL: payload.HTMLURL, Author: payload.Author,
			HeadRef: payload.HeadRef, BaseRef: payload.BaseRef, HeadRepoFullName: payload.HeadRepoFull, HeadRevision: payload.HeadSHA,
			State: payload.State, Draft: payload.Draft, CommentID: comment.ID, CommentURL: comment.HTMLURL,
			CommentBody: payload.Body, ScanRunID: payload.ScanRunID, RemediationID: payload.RemediationID,
			FindingsCount: payload.FindingsCount, CriticalCount: payload.CriticalCount, HighCount: payload.HighCount,
			MediumCount: payload.MediumCount, LowCount: payload.LowCount, InformationalCount: payload.InformationalCount,
			HighestSeverity: payload.HighestSeverity, Actionable: payload.Actionable,
		}); err != nil {
			log.Warn("record pull request review failed", "error", err)
		}
	}
	_ = w.st.RecordAuditEvent(ctx, payload.OrganizationID, "worker", "pr_comment.published", payload.RepositoryID, map[string]any{
		"pull_request_number": payload.Number, "head_revision": payload.HeadSHA,
		"findings_count": payload.FindingsCount, "comment_url": comment.HTMLURL, "remediation_id": payload.RemediationID,
	})
	return nil
}
