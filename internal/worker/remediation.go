package worker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	"github.com/purplepanther/purplepanther/internal/github"
	"github.com/purplepanther/purplepanther/internal/jobs"
	"github.com/purplepanther/purplepanther/internal/remediate"
	"github.com/purplepanther/purplepanther/internal/store"
	"github.com/purplepanther/purplepanther/internal/verify"
)

func (w *worker) runRemediation(ctx context.Context, log *slog.Logger, job *store.Job) error {
	if w.opts.GitHub == nil {
		return errors.New("GitHub App is not configured")
	}
	var payload jobs.RemediatePullRequest
	if err := json.Unmarshal(job.Payload, &payload); err != nil {
		return fmt.Errorf("decode remediation payload: %w", err)
	}
	if payload.RemediationID == "" || payload.Owner == "" || payload.Repo == "" || payload.Number == 0 || payload.HeadSHA == "" || payload.InstallationID == 0 {
		return errors.New("remediation payload is missing repository, revision, pull request, or installation")
	}
	rm, err := w.st.GetRemediation(ctx, payload.RemediationID)
	if err != nil {
		return err
	}
	switch rm.Status {
	case "succeeded", "partial", "manual_required":
		log.Info("remediation already completed", "remediation_id", rm.ID, "status", rm.Status)
		return nil
	case "cancelled":
		return fmt.Errorf("remediation %s was cancelled", rm.ID)
	}
	if err := w.st.StartRemediation(ctx, rm.ID); err != nil {
		return err
	}

	token := ""
	fail := func(result *remediate.Result, cause error) error {
		return w.failRemediation(ctx, log, rm, payload.Owner, payload.Repo, token, result, cause)
	}

	installationToken, _, err := w.opts.GitHub.InstallationToken(ctx, payload.InstallationID)
	if err != nil {
		return fail(nil, fmt.Errorf("get installation token: %w", err))
	}
	token = installationToken
	pr, err := w.opts.GitHub.GetPullRequest(ctx, payload.Owner, payload.Repo, payload.Number, token)
	if err != nil {
		return fail(nil, fmt.Errorf("read pull request: %w", err))
	}
	headFull := strings.TrimSpace(payload.HeadRepoFull)
	headOwner, headName := strings.TrimSpace(payload.HeadRepoOwner), strings.TrimSpace(payload.HeadRepoName)
	if pr.Head.Repo != nil {
		if full := strings.TrimSpace(pr.Head.Repo.FullName); full != "" {
			headFull = full
		}
		if headOwner == "" {
			headOwner = strings.TrimSpace(pr.Head.Repo.Owner.Login)
		}
		if headName == "" {
			headName = strings.TrimSpace(pr.Head.Repo.Name)
		}
	}
	if (headOwner == "" || headName == "") && headFull != "" {
		headOwner, headName = splitRepoFullName(headFull)
	}
	if headFull == "" && headOwner != "" && headName != "" {
		headFull = headOwner + "/" + headName
	}
	baseFull := strings.TrimSpace(payload.Owner) + "/" + strings.TrimSpace(payload.Repo)
	isFork := headFull != "" && !strings.EqualFold(headFull, baseFull)

	scanFindings, err := w.st.ListScanRunFindings(ctx, rm.ScanRunID)
	if err != nil {
		return fail(nil, fmt.Errorf("load scan findings: %w", err))
	}
	byID := map[string]store.ScanRunFinding{}
	for _, finding := range scanFindings {
		byID[finding.ID] = finding
	}
	findings := make([]remediate.Finding, 0, len(rm.Items))
	for _, item := range rm.Items {
		finding := remediate.Finding{
			ID:        item.FindingID,
			Engine:    item.Engine,
			Title:     item.Title,
			Severity:  item.Severity,
			Path:      item.Path,
			StartLine: item.StartLine,
		}
		if scanned, ok := byID[item.FindingID]; ok {
			finding.ID = scanned.ID
			finding.Engine = scanned.Engine
			finding.Fingerprint = scanned.Fingerprint
			finding.Title = scanned.Title
			finding.Description = scanned.Description
			finding.Severity = scanned.Severity
			finding.CWE = scanned.CWE
			finding.Path = scanned.Path
			finding.StartLine = scanned.StartLine
			finding.EndLine = scanned.EndLine
			finding.Evidence = scanned.Evidence
		}
		findings = append(findings, finding)
	}

	workspace := filepath.Join(w.opts.WorkspaceDir, "remediation-"+job.ID)
	defer os.RemoveAll(workspace)
	if _, err := w.fetchPullRequestRevisionWorkspace(ctx, log, payload.Owner, payload.Repo, payload.Number, payload.HeadSHA, headOwner, headName, headFull, token, workspace); err != nil {
		return fail(nil, fmt.Errorf("prepare remediation workspace: %w", err))
	}
	verificationConfig, err := w.st.GetVerificationConfig(ctx, payload.RepositoryID)
	if err != nil {
		return fail(nil, fmt.Errorf("load verification configuration: %w", err))
	}
	verificationEnabled := verificationConfig.Enabled && len(verificationConfig.Projects) > 0
	baselineWorkspace := filepath.Join(w.opts.WorkspaceDir, "remediation-baseline-"+job.ID)
	needsBaseline := verificationEnabled || isFork
	if needsBaseline {
		defer os.RemoveAll(baselineWorkspace)
		if err := copyWorkspaceTree(workspace, baselineWorkspace); err != nil {
			return fail(nil, fmt.Errorf("prepare baseline workspace: %w", err))
		}
	}
	result, err := remediate.ApplyWithSAST(workspace, findings, w.sastRemediationFixer(ctx, log, rm, workspace))
	if err != nil {
		return fail(nil, fmt.Errorf("apply remediation: %w", err))
	}

	var verification *verify.Run
	if result.FixedCount > 0 {
		if verificationEnabled {
			if w.opts.Verifier == nil {
				summary := "Verification runner is not configured for this PurplePanther deployment."
				run, saveErr := w.st.SaveVerificationRun(ctx, payload.OrganizationID, payload.RepositoryID, rm.ID, "error", summary, verify.Result{Status: "error", Error: summary})
				if saveErr == nil {
					verification = &run
				}
				return fail(&result, errors.New(summary))
			}
			runnerResult, verifyErr := w.opts.Verifier.Verify(ctx, verify.Spec{
				RemediationID: rm.ID,
				Repository:    payload.Owner + "/" + payload.Repo,
				Projects:      verificationConfig.Projects,
			}, baselineWorkspace, workspace)
			if verifyErr != nil {
				summary := verifyErr.Error()
				run, saveErr := w.st.SaveVerificationRun(ctx, payload.OrganizationID, payload.RepositoryID, rm.ID, "error", summary, verify.Result{Status: "error", Error: summary})
				if saveErr == nil {
					verification = &run
				}
				return fail(&result, fmt.Errorf("verification runner failed: %w", verifyErr))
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
			run, saveErr := w.st.SaveVerificationRun(ctx, payload.OrganizationID, payload.RepositoryID, rm.ID, status, summary, runnerResult)
			if saveErr != nil {
				return fail(&result, fmt.Errorf("record verification result: %w", saveErr))
			}
			verification = &run
			if status != "passed" {
				return fail(&result, fmt.Errorf("verification %s: %s", status, summary))
			}
		} else {
			summary := "No verification runner projects are configured for this repository."
			run, saveErr := w.st.SaveVerificationRun(ctx, payload.OrganizationID, payload.RepositoryID, rm.ID, "not_configured", summary, verify.Result{})
			if saveErr == nil {
				verification = &run
			}
		}
	}

	branchName := ""
	fixPRNumber := 0
	fixPRURL := ""
	if result.FixedCount > 0 {
		headRef := pr.Head.Ref
		if headRef == "" {
			headRef = payload.HeadRef
		}
		baseRef := pr.Base.Ref
		if baseRef == "" {
			baseRef = payload.BaseRef
		}
		parentSHA := payload.HeadSHA
		if parentSHA == "" {
			parentSHA = pr.Head.SHA
		}
		branchName = "purplepanther/fix-" + shortRemediationID(rm.ID)

		existingPR, found, err := w.opts.GitHub.FindOpenPullRequestByHead(ctx, payload.Owner, payload.Repo, token, branchName)
		if err != nil {
			return fail(&result, fmt.Errorf("look up existing fix pull request: %w", err))
		}
		if found {
			fixPRNumber = existingPR.Number
			fixPRURL = existingPR.HTMLURL
		} else if isFork {
			baseSHA := strings.TrimSpace(payload.BaseSHA)
			if baseRef != "" {
				if resolved, resolveErr := w.opts.GitHub.CommitSHA(ctx, payload.Owner, payload.Repo, baseRef, token); resolveErr == nil && resolved != "" {
					baseSHA = resolved
				}
			}
			if baseSHA == "" {
				baseSHA = strings.TrimSpace(pr.Base.SHA)
			}
			if baseSHA == "" {
				return fail(&result, errors.New("pull request base revision is unknown for fork remediation"))
			}
			if baseRef == "" {
				return fail(&result, errors.New("pull request base branch is unknown for fork remediation"))
			}
			patch, patchErr := generateWorkspacePatch(ctx, baselineWorkspace, workspace, result.ChangedFiles)
			if patchErr != nil {
				return fail(&result, fmt.Errorf("build fork remediation patch: %w", patchErr))
			}
			baseWorkspace := filepath.Join(w.opts.WorkspaceDir, "remediation-base-"+job.ID)
			defer os.RemoveAll(baseWorkspace)
			if err := w.fetchRevisionWorkspace(ctx, payload.Owner, payload.Repo, baseSHA, token, baseWorkspace); err != nil {
				return fail(&result, fmt.Errorf("prepare fork base workspace: %w", err))
			}
			if err := applyWorkspacePatch(ctx, baseWorkspace, patch); err != nil {
				return fail(&result, fmt.Errorf("fork remediation patch could not apply cleanly to the base branch: %w", err))
			}
			note := fmt.Sprintf("PurplePanther opened this fix pull request against `%s` because pull request #%d comes from fork `%s`. It contains only the automated remediation patch applied to the base revision; review it alongside the fork pull request.", baseRef, payload.Number, headFull)
			fixPR, err := w.createFixPullRequest(ctx, log, payload, rm, result, baseWorkspace, token, branchName, baseRef, baseSHA, verification, note)
			if err != nil {
				return fail(&result, err)
			}
			fixPRNumber = fixPR.Number
			fixPRURL = fixPR.HTMLURL
		} else {
			if headRef == "" {
				return fail(&result, errors.New("pull request head branch is unknown"))
			}
			if parentSHA == "" {
				return fail(&result, errors.New("pull request head revision is unknown"))
			}
			fixPR, err := w.createFixPullRequest(ctx, log, payload, rm, result, workspace, token, branchName, headRef, parentSHA, verification, "")
			if err != nil {
				return fail(&result, err)
			}
			fixPRNumber = fixPR.Number
			fixPRURL = fixPR.HTMLURL
		}
	}

	updates := remediationItemUpdates(rm.Items, result.Items)
	needsReview := result.ManualCount + result.SkippedCount
	status := "manual_required"
	summary := fmt.Sprintf("%d finding(s) require manual review; no safe automated fixes were available.", needsReview)
	if result.FixedCount > 0 {
		summary = fmt.Sprintf("%d automated fix(es) proposed, %d item(s) need manual review.", result.FixedCount, needsReview)
		if verification != nil {
			switch verification.Status {
			case "passed":
				summary += " Verification passed."
			case "not_configured":
				summary += " Verification not configured."
			}
		}
		if needsReview == 0 {
			status = "succeeded"
		} else {
			status = "partial"
		}
	}
	updated, err := w.st.CompleteRemediation(ctx, rm.ID, status, summary, branchName, fixPRNumber, fixPRURL, "", result.FixedCount, needsReview, updates)
	if err != nil {
		return err
	}
	w.refreshPRComment(ctx, log, updated, payload.Owner, payload.Repo, token)
	log.Info("remediation complete",
		"remediation_id", rm.ID,
		"status", status,
		"fixed", result.FixedCount,
		"manual", needsReview,
		"fix_pull_request", fixPRURL,
		"changed_files", len(result.ChangedFiles),
	)
	return nil
}

func (w *worker) failRemediation(ctx context.Context, log *slog.Logger, rm store.Remediation, owner, repo, token string, result *remediate.Result, cause error) error {
	resultByID := map[string]remediate.ItemResult{}
	if result != nil {
		for _, item := range result.Items {
			resultByID[item.FindingID] = item
		}
	}
	updates := make([]store.RemediationItemUpdate, 0, len(rm.Items))
	for _, item := range rm.Items {
		update := store.RemediationItemUpdate{
			ID:     item.ID,
			Status: "manual",
			Detail: "Remediation failed before a fix could be published: " + cause.Error(),
		}
		if planned, ok := resultByID[item.FindingID]; ok {
			switch planned.Status {
			case "fixed":
				update.Detail = "Automated fix could not be published: " + cause.Error()
			default:
				update.Status = planned.Status
				update.Detail = planned.Detail
			}
		}
		updates = append(updates, update)
	}
	updated, err := w.st.CompleteRemediation(context.WithoutCancel(ctx), rm.ID, "failed", "PurplePanther could not create the fix.", "", 0, "", cause.Error(), 0, len(rm.Items), updates)
	if err != nil {
		log.Error("record remediation failure failed", "error", err)
	} else if token != "" {
		w.refreshPRComment(context.WithoutCancel(ctx), log, updated, owner, repo, token)
	}
	return cause
}

func (w *worker) createFixPullRequest(ctx context.Context, log *slog.Logger, payload jobs.RemediatePullRequest, rm store.Remediation, result remediate.Result, workspace, token, branchName, baseRef, parentSHA string, verification *verify.Run, note string) (github.PullRequestInfo, error) {
	parentTreeSHA, err := w.opts.GitHub.GetCommitTreeSHA(ctx, payload.Owner, payload.Repo, token, parentSHA)
	if err != nil {
		return github.PullRequestInfo{}, fmt.Errorf("read revision tree: %w", err)
	}
	entries := make([]github.GitTreeEntry, 0, len(result.ChangedFiles))
	for _, rel := range result.ChangedFiles {
		full := filepath.Join(workspace, filepath.FromSlash(rel))
		relative, err := filepath.Rel(workspace, full)
		if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
			return github.PullRequestInfo{}, fmt.Errorf("changed file escapes workspace: %s", rel)
		}
		data, err := os.ReadFile(full)
		if err != nil {
			return github.PullRequestInfo{}, fmt.Errorf("read changed file %s: %w", rel, err)
		}
		entries = append(entries, github.GitTreeEntry{
			Path:    rel,
			Mode:    "100644",
			Type:    "blob",
			Content: string(data),
		})
	}
	if len(entries) == 0 {
		return github.PullRequestInfo{}, errors.New("no changed files were produced for the fix")
	}
	treeSHA, err := w.opts.GitHub.CreateTree(ctx, payload.Owner, payload.Repo, token, parentTreeSHA, entries)
	if err != nil {
		return github.PullRequestInfo{}, fmt.Errorf("create fix tree: %w", err)
	}
	commitMessage := remediationCommitMessage(payload.Number, rm, result)
	commitSHA, err := w.opts.GitHub.CreateCommit(ctx, payload.Owner, payload.Repo, token, commitMessage, treeSHA, []string{parentSHA})
	if err != nil {
		return github.PullRequestInfo{}, fmt.Errorf("create fix commit: %w", err)
	}
	ref := "heads/" + branchName
	existingSHA, err := w.opts.GitHub.GetRef(ctx, payload.Owner, payload.Repo, token, ref)
	if err != nil && !github.IsNotFound(err) {
		return github.PullRequestInfo{}, fmt.Errorf("read fix branch: %w", err)
	}
	if err == nil && existingSHA != "" {
		if err := w.opts.GitHub.UpdateRef(ctx, payload.Owner, payload.Repo, token, ref, commitSHA, true); err != nil {
			return github.PullRequestInfo{}, fmt.Errorf("update fix branch: %w", err)
		}
	} else {
		if err := w.opts.GitHub.CreateRef(ctx, payload.Owner, payload.Repo, token, "refs/"+ref, commitSHA); err != nil {
			return github.PullRequestInfo{}, fmt.Errorf("create fix branch: %w", err)
		}
	}
	consoleURL := strings.TrimRight(w.opts.PublicURL, "/") + "/#remediations"
	body := remediationPullRequestBody(payload.Number, rm.HeadRevision, result, rm.Items, consoleURL, verification)
	if strings.TrimSpace(note) != "" {
		body = strings.TrimSpace(note) + "\n\n" + body
	}
	pr, err := w.opts.GitHub.CreatePullRequest(ctx, payload.Owner, payload.Repo, token, github.CreatePullRequestRequest{
		Title: fmt.Sprintf("fix: PurplePanther remediation for PR #%d", payload.Number),
		Head:  branchName,
		Base:  baseRef,
		Body:  body,
	})
	if err != nil {
		return github.PullRequestInfo{}, fmt.Errorf("open fix pull request: %w", err)
	}
	if pr.HTMLURL == "" {
		pr.HTMLURL = fmt.Sprintf("https://github.com/%s/%s/pull/%d", payload.Owner, payload.Repo, pr.Number)
	}
	log.Info("fix pull request created", "pull_request", pr.HTMLURL)
	return pr, nil
}

func remediationItemUpdates(items []store.RemediationItem, results []remediate.ItemResult) []store.RemediationItemUpdate {
	byFinding := map[string]remediate.ItemResult{}
	for _, result := range results {
		if result.FindingID != "" {
			byFinding[result.FindingID] = result
		}
	}
	updates := make([]store.RemediationItemUpdate, 0, len(items))
	for i, item := range items {
		update := store.RemediationItemUpdate{ID: item.ID, Status: item.Status, Detail: item.Detail}
		if result, ok := byFinding[item.FindingID]; ok {
			update.Status = result.Status
			update.Detail = result.Detail
		} else if i < len(results) && results[i].FindingID == "" {
			update.Status = results[i].Status
			update.Detail = results[i].Detail
		}
		updates = append(updates, update)
	}
	return updates
}

func remediationItemLookup(items []store.RemediationItem) map[string]store.RemediationItem {
	lookup := map[string]store.RemediationItem{}
	for _, item := range items {
		lookup[item.FindingID] = item
	}
	return lookup
}

func remediationCommitMessage(prNumber int, rm store.Remediation, result remediate.Result) string {
	var b strings.Builder
	fmt.Fprintf(&b, "fix: apply PurplePanther remediation for PR #%d\n\n", prNumber)
	fmt.Fprintf(&b, "Automated fixes proposed by PurplePanther (%d):\n", result.FixedCount)
	lookup := remediationItemLookup(rm.Items)
	written := 0
	for _, item := range result.Items {
		if item.Status != "fixed" {
			continue
		}
		title := "finding"
		if meta, ok := lookup[item.FindingID]; ok && meta.Title != "" {
			title = meta.Title
		}
		fmt.Fprintf(&b, "- %s\n", title)
		written++
		if written >= 30 {
			b.WriteString("- ...\n")
			break
		}
	}
	return b.String()
}

func remediationPullRequestBody(prNumber int, revision string, result remediate.Result, items []store.RemediationItem, consoleURL string, verification *verify.Run) string {
	var b strings.Builder
	b.WriteString("## PurplePanther remediation\n\n")
	fmt.Fprintf(&b, "Automated fixes for pull request #%d at revision `%s`.\n\n", prNumber, shortRevision(revision))
	lookup := remediationItemLookup(items)
	b.WriteString("### Automated fixes\n\n")
	if result.FixedCount == 0 {
		b.WriteString("None.\n\n")
	} else {
		written := 0
		for _, item := range result.Items {
			if item.Status != "fixed" {
				continue
			}
			meta := lookup[item.FindingID]
			fmt.Fprintf(&b, "- **[%s]** %s", engineLabelForBody(meta.Engine), meta.Title)
			if meta.Path != "" {
				fmt.Fprintf(&b, " — `%s`", meta.Path)
			}
			if item.Detail != "" {
				fmt.Fprintf(&b, " — %s", item.Detail)
			}
			b.WriteString("\n")
			written++
			if written >= 50 {
				b.WriteString("- ...\n")
				break
			}
		}
		b.WriteString("\n")
	}
	manual := 0
	for _, item := range result.Items {
		if item.Status != "fixed" {
			manual++
		}
	}
	b.WriteString("### Manual follow-up\n\n")
	if manual == 0 {
		b.WriteString("None.\n\n")
	} else {
		written := 0
		for _, item := range result.Items {
			if item.Status == "fixed" {
				continue
			}
			meta := lookup[item.FindingID]
			fmt.Fprintf(&b, "- **[%s]** %s", engineLabelForBody(meta.Engine), meta.Title)
			if meta.Path != "" {
				fmt.Fprintf(&b, " — `%s`", meta.Path)
			}
			if item.Detail != "" {
				fmt.Fprintf(&b, " — %s", item.Detail)
			}
			b.WriteString("\n")
			written++
			if written >= 50 {
				b.WriteString("- ...\n")
				break
			}
		}
		b.WriteString("\n")
	}
	b.WriteString(remediationVerificationSection(verification))
	if consoleURL != "" {
		fmt.Fprintf(&b, "Tracked in PurplePanther: %s\n", consoleURL)
	}
	return b.String()
}

func engineLabelForBody(engine string) string {
	switch engine {
	case "betterleaks":
		return "Secrets"
	case "sca":
		return "SCA"
	case "license":
		return "License"
	case "ai_sast":
		return "AI SAST"
	default:
		return engine
	}
}

func shortRemediationID(id string) string {
	clean := strings.ReplaceAll(id, "-", "")
	if len(clean) > 8 {
		return clean[:8]
	}
	return clean
}

func shortRevision(revision string) string {
	if len(revision) > 12 {
		return revision[:12]
	}
	return revision
}
