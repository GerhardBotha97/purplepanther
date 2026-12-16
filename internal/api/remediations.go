package api

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"strings"
	"time"

	"github.com/purplepanther/purplepanther/internal/auth"
	"github.com/purplepanther/purplepanther/internal/jobs"
	"github.com/purplepanther/purplepanther/internal/remediate"
	"github.com/purplepanther/purplepanther/internal/store"
)

func (s *Server) remediations(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	limit, offset := pageParams(r, 100)
	out, total, err := s.store.ListRemediations(ctx, limit, offset, principalRepositories(r), strings.TrimSpace(r.URL.Query().Get("repository_id")))
	if err != nil {
		s.log.Error("list remediations failed", "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "remediations unavailable"})
		return
	}
	if out == nil {
		out = []store.Remediation{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"remediations": out,
		"pagination": map[string]any{
			"limit":  limit,
			"offset": offset,
			"total":  total,
		},
	})
}

func (s *Server) remediationDetail(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	remediation, err := s.store.GetRemediation(ctx, r.PathValue("id"))
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "remediation not found"})
		return
	}
	principal, _ := auth.FromContext(r.Context())
	if !principal.CanRepo(remediation.RepositoryID) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "remediation not found"})
		return
	}
	writeJSON(w, http.StatusOK, remediation)
}

func (s *Server) remediationFixPrompt(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	remediation, err := s.store.GetRemediation(ctx, r.PathValue("id"))
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "remediation not found"})
		return
	}
	principal, _ := auth.FromContext(r.Context())
	if !principal.CanRepo(remediation.RepositoryID) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "remediation not found"})
		return
	}
	prompt, err := s.buildFixPrompt(ctx, remediation)
	if err != nil {
		s.log.Error("build fix prompt failed", "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "fix prompt unavailable"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"remediation_id": remediation.ID,
		"prompt":         prompt,
	})
}

func (s *Server) buildFixPrompt(ctx context.Context, remediation store.Remediation) (string, error) {
	var findings []store.ScanRunFinding
	if remediation.ScanRunID != "" {
		var err error
		findings, err = s.store.ListScanRunFindings(ctx, remediation.ScanRunID)
		if err != nil {
			return "", err
		}
	}
	data := remediate.FixPromptData{
		Repository:        remediation.RepositoryName,
		PullRequestNumber: remediation.PullRequestNumber,
		Revision:          remediation.HeadRevision,
	}
	for _, finding := range findings {
		data.Findings = append(data.Findings, remediate.FixPromptFinding{
			Engine:      finding.Engine,
			Title:       finding.Title,
			Description: finding.Description,
			Severity:    finding.Severity,
			CWE:         finding.CWE,
			Path:        finding.Path,
			StartLine:   finding.StartLine,
			EndLine:     finding.EndLine,
			Evidence:    finding.Evidence,
		})
	}
	if len(data.Findings) == 0 {
		for _, item := range remediation.Items {
			data.Findings = append(data.Findings, remediate.FixPromptFinding{
				Engine:    item.Engine,
				Title:     item.Title,
				Severity:  item.Severity,
				Path:      item.Path,
				StartLine: item.StartLine,
			})
		}
	}
	return remediate.RenderFixPrompt(data), nil
}

// remediationCopyFixPage is the public signed target for the Copy fix link in
// the pull request comment. It only renders the remediation brief; it never
// creates a branch or pull request.
func (s *Server) remediationCopyFixPage(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	token := r.URL.Query().Get("token")
	if err := remediate.VerifyActionToken(s.cfg.LinkSigningKey(), id, token, time.Now().UTC()); err != nil {
		s.renderCopyFixPage(w, http.StatusForbidden, "Copy fix link is invalid or expired", "This PurplePanther Copy fix link is invalid or has expired. Re-run the pull request scan or open the PurplePanther console for a fresh link.", "", nil)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	remediation, err := s.store.GetRemediation(ctx, id)
	if err != nil {
		s.renderCopyFixPage(w, http.StatusNotFound, "Remediation not found", "The remediation record could not be found.", "", nil)
		return
	}
	prompt, err := s.buildFixPrompt(ctx, remediation)
	if err != nil {
		s.log.Error("build public fix prompt failed", "error", err)
		s.renderCopyFixPage(w, http.StatusInternalServerError, "Unable to build fix prompt", "PurplePanther could not load the findings for this remediation.", "", &remediation)
		return
	}
	s.renderCopyFixPage(w, http.StatusOK, "Copy fix", "Copy this remediation prompt and paste it into your coding agent. This does not create a branch or pull request.", prompt, &remediation)
}

func (s *Server) renderCopyFixPage(w http.ResponseWriter, status int, title, message, prompt string, remediation *store.Remediation) {
	consoleURL := strings.TrimRight(s.cfg.PublicURL, "/") + "/#remediations"
	var b strings.Builder
	b.WriteString("<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n")
	b.WriteString("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n")
	b.WriteString("<title>" + html.EscapeString(title) + " · PurplePanther</title>\n")
	b.WriteString("<style>body{font-family:system-ui,sans-serif;background:#0b0d14;color:#e5e7eb;margin:0;padding:48px 20px}main{max-width:860px;margin:0 auto;background:#161a26;border:1px solid #2a3042;border-radius:14px;padding:28px}h1{margin-top:0;font-size:22px}p{line-height:1.55;color:#a7b0c0}.button{display:inline-block;border:0;border-radius:10px;background:#a78bfa;color:#090b12;padding:11px 16px;font-weight:700;text-decoration:none;cursor:pointer;margin:8px 8px 0 0}.button.secondary{background:#243047;color:#e5e7eb}.meta{font-size:13px;color:#8b95a8;margin-top:18px}textarea{width:100%;min-height:380px;box-sizing:border-box;margin-top:18px;border:1px solid #2a3042;border-radius:10px;background:#0f121b;color:#dbe4f5;padding:14px;font:13px/1.55 SFMono-Regular,ui-monospace,Menlo,Consolas,monospace;resize:vertical}</style>\n")
	b.WriteString("</head>\n<body><main>\n")
	b.WriteString("<h1>" + html.EscapeString(title) + "</h1>\n")
	b.WriteString("<p>" + html.EscapeString(message) + "</p>\n")
	if remediation != nil {
		b.WriteString("<p class=\"meta\">")
		b.WriteString(html.EscapeString(remediation.RepositoryName))
		if remediation.PullRequestNumber > 0 {
			b.WriteString(fmt.Sprintf(" · PR #%d", remediation.PullRequestNumber))
		}
		b.WriteString(" · status <code>" + html.EscapeString(remediation.Status) + "</code>")
		b.WriteString("</p>\n")
	}
	if prompt != "" {
		b.WriteString("<textarea id=\"fix-prompt\" readonly aria-label=\"Fix prompt\">" + html.EscapeString(prompt) + "</textarea>\n")
		b.WriteString("<div>\n")
		b.WriteString("<button class=\"button\" id=\"copy-button\" type=\"button\" onclick=\"copyFixPrompt()\">📋 Copy fix prompt</button>\n")
		b.WriteString("<a class=\"button secondary\" href=\"" + html.EscapeString(consoleURL) + "\">Open PurplePanther console</a>\n")
		b.WriteString("</div>\n<div id=\"copy-status\" class=\"meta\" aria-live=\"polite\"></div>\n")
		b.WriteString("<script>async function copyFixPrompt(){const area=document.getElementById('fix-prompt');const button=document.getElementById('copy-button');try{await navigator.clipboard.writeText(area.value);}catch(err){area.focus();area.select();document.execCommand('copy');}button.textContent='Copied';document.getElementById('copy-status').textContent='Prompt copied to clipboard.';}</script>\n")
	} else {
		b.WriteString("<a class=\"button\" href=\"" + html.EscapeString(consoleURL) + "\">Open PurplePanther console</a>\n")
	}
	b.WriteString("</main></body></html>\n")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(b.String()))
}

func (s *Server) requestRemediation(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	id := r.PathValue("id")
	remediation, err := s.store.GetRemediation(ctx, id)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "remediation not found"})
		return
	}
	principal, _ := auth.FromContext(r.Context())
	if !principal.CanRepo(remediation.RepositoryID) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "remediation not found"})
		return
	}
	if remediation.Status == "cancelled" {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "remediation was superseded by a newer revision"})
		return
	}
	updated, changed, jobID, err := s.requestRemediationInternal(ctx, id, principal.ID)
	if err != nil {
		s.log.Error("request remediation failed", "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "remediation request failed"})
		return
	}
	status := "queued"
	code := http.StatusAccepted
	if !changed {
		status = "already_requested"
		code = http.StatusOK
	}
	writeJSON(w, code, map[string]any{
		"remediation": updated,
		"job_id":      jobID,
		"status":      status,
	})
}

func (s *Server) requestRemediationInternal(ctx context.Context, id, actor string) (store.Remediation, bool, string, error) {
	remediation, changed, err := s.store.RequestRemediation(ctx, id, actor)
	if err != nil {
		return store.Remediation{}, false, "", err
	}
	if !changed {
		return remediation, false, "", nil
	}
	target, err := s.store.GetRepositoryTarget(ctx, remediation.RepositoryID)
	if err != nil {
		_ = s.store.RevertRemediationRequest(context.WithoutCancel(ctx), id)
		return store.Remediation{}, false, "", err
	}
	payload, err := json.Marshal(jobs.RemediatePullRequest{
		OrganizationID: remediation.OrganizationID,
		RepositoryID:   remediation.RepositoryID,
		InstallationID: target.InstallationID,
		Owner:          target.Owner,
		Repo:           target.Name,
		Number:         remediation.PullRequestNumber,
		HeadSHA:        remediation.HeadRevision,
		BaseSHA:        remediation.BaseRevision,
		HeadRef:        remediation.HeadRef,
		BaseRef:        remediation.BaseRef,
		HeadRepoOwner:  remediation.HeadRepoOwner,
		HeadRepoName:   remediation.HeadRepoName,
		HeadRepoFull:   remediation.HeadRepoFullName,
		RemediationID:  remediation.ID,
	})
	if err != nil {
		_ = s.store.RevertRemediationRequest(context.WithoutCancel(ctx), id)
		return store.Remediation{}, false, "", err
	}
	jobID, err := s.store.EnqueueJob(ctx, "remediate.pull_request", payload, "remediation:"+remediation.ID)
	if err != nil {
		_ = s.store.RevertRemediationRequest(context.WithoutCancel(ctx), id)
		return store.Remediation{}, false, "", err
	}
	return remediation, true, jobID, nil
}

// remediationAction is the signed one-click target for the Fix now link in the
// pull request comment. It is public because the link is clicked from GitHub,
// but the HMAC token limits it to one remediation for a bounded time.
func (s *Server) remediationAction(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	token := r.URL.Query().Get("token")
	if err := remediate.VerifyActionToken(s.cfg.LinkSigningKey(), id, token, time.Now().UTC()); err != nil {
		s.renderRemediationPage(w, http.StatusForbidden, "Fix now link is invalid or expired", "This PurplePanther remediation link is invalid or has expired. Open the PurplePanther console or re-run the pull request scan to get a fresh comment.", nil)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	remediation, err := s.store.GetRemediation(ctx, id)
	if err != nil {
		s.renderRemediationPage(w, http.StatusNotFound, "Remediation not found", "The remediation record could not be found.", nil)
		return
	}
	if remediation.Status == "offered" || remediation.Status == "failed" {
		_, changed, _, err := s.requestRemediationInternal(ctx, id, "github_comment")
		if err != nil {
			s.log.Error("public remediation request failed", "error", err)
			s.renderRemediationPage(w, http.StatusInternalServerError, "Unable to start remediation", "PurplePanther could not queue the fix job. Check the console or try again.", &remediation)
			return
		}
		if changed {
			remediation, err = s.store.GetRemediation(ctx, id)
			if err != nil {
				s.renderRemediationPage(w, http.StatusInternalServerError, "Remediation queued", "The fix job was queued, but the latest status could not be loaded.", nil)
				return
			}
		}
	}
	s.renderRemediationPage(w, http.StatusOK, remediationActionTitle(remediation.Status), remediationActionMessage(remediation), &remediation)
}

func remediationActionTitle(status string) string {
	switch status {
	case "queued":
		return "Fix now requested"
	case "running":
		return "PurplePanther is creating the fix"
	case "succeeded":
		return "Fix pull request ready"
	case "partial":
		return "Fix pull request ready with manual follow-up"
	case "manual_required":
		return "Manual remediation required"
	case "failed":
		return "Remediation failed"
	case "cancelled":
		return "Remediation superseded"
	default:
		return "PurplePanther remediation"
	}
}

func remediationActionMessage(remediation store.Remediation) string {
	switch remediation.Status {
	case "queued":
		return "The remediation job is queued. This page refreshes automatically while PurplePanther prepares the fix."
	case "running":
		return "PurplePanther is analyzing the revision and preparing a fix pull request. This page refreshes automatically."
	case "succeeded", "partial":
		if remediation.FixPullRequestURL != "" {
			return fmt.Sprintf("PurplePanther proposed %d automated fix(es); %d item(s) need manual review. The fix pull request targets the pull request branch.", remediation.FixedCount, remediation.ManualCount)
		}
		return "PurplePanther completed the remediation."
	case "manual_required":
		return "No safe automated edits were available for these findings. The remediation record lists the manual follow-up items in PurplePanther."
	case "failed":
		if strings.TrimSpace(remediation.Error) != "" {
			return "PurplePanther could not create the fix: " + remediation.Error
		}
		return "PurplePanther could not create the fix. See the remediation record in the console."
	case "cancelled":
		return "A newer revision of this pull request has a newer review comment. Open the PurplePanther console for the latest remediation record."
	default:
		return "Track this remediation in the PurplePanther console."
	}
}

func (s *Server) renderRemediationPage(w http.ResponseWriter, status int, title, message string, remediation *store.Remediation) {
	consoleURL := strings.TrimRight(s.cfg.PublicURL, "/") + "/#remediations"
	refresh := false
	var b strings.Builder
	b.WriteString("<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n")
	b.WriteString("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n")
	if remediation != nil && (remediation.Status == "queued" || remediation.Status == "running") {
		refresh = true
		b.WriteString("<meta http-equiv=\"refresh\" content=\"4\">\n")
	}
	b.WriteString("<title>" + html.EscapeString(title) + " · PurplePanther</title>\n")
	b.WriteString("<style>body{font-family:system-ui,sans-serif;background:#0b0d14;color:#e5e7eb;margin:0;padding:48px 20px}main{max-width:720px;margin:0 auto;background:#161a26;border:1px solid #2a3042;border-radius:14px;padding:28px}h1{margin-top:0;font-size:22px}p{line-height:1.55;color:#a7b0c0}.button{display:inline-block;border-radius:10px;background:#a78bfa;color:#090b12;padding:11px 16px;font-weight:700;text-decoration:none;margin:8px 8px 0 0}.meta{font-size:13px;color:#8b95a8;margin-top:18px}code{background:#0f121b;padding:2px 6px;border-radius:6px;color:#ddd6fe}</style>\n")
	b.WriteString("</head>\n<body><main>\n")
	b.WriteString("<h1>" + html.EscapeString(title) + "</h1>\n")
	b.WriteString("<p>" + html.EscapeString(message) + "</p>\n")
	if remediation != nil {
		b.WriteString("<p class=\"meta\">")
		b.WriteString(html.EscapeString(remediation.RepositoryName))
		if remediation.PullRequestNumber > 0 {
			b.WriteString(fmt.Sprintf(" · PR #%d", remediation.PullRequestNumber))
		}
		b.WriteString(" · status <code>" + html.EscapeString(remediation.Status) + "</code>")
		b.WriteString(" · " + fmt.Sprintf("%d findings", remediation.FindingsCount))
		if remediation.FixedCount > 0 || remediation.ManualCount > 0 {
			b.WriteString(fmt.Sprintf(" · %d fixed · %d manual", remediation.FixedCount, remediation.ManualCount))
		}
		b.WriteString("</p>\n")
		if remediation.FixPullRequestURL != "" {
			b.WriteString("<a class=\"button\" href=\"" + html.EscapeString(remediation.FixPullRequestURL) + "\">Open fix pull request</a>\n")
		}
		if remediation.CommentURL != "" {
			b.WriteString("<a class=\"button\" href=\"" + html.EscapeString(remediation.CommentURL) + "\">Open PR comment</a>\n")
		}
	}
	b.WriteString("<a class=\"button\" href=\"" + html.EscapeString(consoleURL) + "\">Open PurplePanther console</a>\n")
	if refresh {
		b.WriteString("<p class=\"meta\">Refreshing automatically...</p>\n")
	}
	b.WriteString("</main></body></html>\n")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(b.String()))
}
