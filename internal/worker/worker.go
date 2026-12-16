package worker

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/purplepanther/purplepanther/internal/aisast"
	"github.com/purplepanther/purplepanther/internal/codegraph"
	"github.com/purplepanther/purplepanther/internal/config"
	"github.com/purplepanther/purplepanther/internal/discovery"
	"github.com/purplepanther/purplepanther/internal/fetch"
	"github.com/purplepanther/purplepanther/internal/github"
	"github.com/purplepanther/purplepanther/internal/jobs"
	licensepolicy "github.com/purplepanther/purplepanther/internal/license"
	"github.com/purplepanther/purplepanther/internal/notify"
	"github.com/purplepanther/purplepanther/internal/sbom"
	"github.com/purplepanther/purplepanther/internal/sca"
	"github.com/purplepanther/purplepanther/internal/scanner"
	scanremote "github.com/purplepanther/purplepanther/internal/scanner/remote"
	"github.com/purplepanther/purplepanther/internal/secret"
	"github.com/purplepanther/purplepanther/internal/store"
	"github.com/purplepanther/purplepanther/internal/verify"
)

// Options carries the worker's external integrations.
type Options struct {
	GitHub                *github.Client
	Secrets               scanner.Adapter
	AI                    *aisast.Analyzer
	WorkspaceDir          string
	CheckName             string
	AICheckName           string
	VerificationCheckName string
	PublicURL             string
	BetterleaksConfig     string
	DemoRoot              string
	SecretsMode           string
	SyftBinary            string
	SyftMode              string
	OSVScannerMode        string
	OSVScannerBinary      string
	OSVScannerTimeout     time.Duration
	OSVDatabaseDir        string
	OSVDatabaseURL        string
	OSVDatabaseEcosystems string
	OSVDatabaseTimeout    time.Duration
	ScanRunner            *scanremote.Client
	Enforce               bool
	Notifier              *notify.Notifier
	SecretBox             *secret.Box
	Verifier              *verify.Client
}

type worker struct {
	cfg  config.Config
	opts Options
	st   *store.Store
	log  *slog.Logger
	id   string
}

// Run polls the PostgreSQL job queue until the context is cancelled.
func Run(ctx context.Context, cfg config.Config, st *store.Store, log *slog.Logger, opts Options) error {
	id := cfg.WorkerID
	if id == "" {
		host, _ := os.Hostname()
		id = fmt.Sprintf("%s-%d", host, os.Getpid())
	}
	if opts.WorkspaceDir == "" {
		opts.WorkspaceDir = cfg.WorkspaceDir
	}
	if opts.WorkspaceDir == "" {
		opts.WorkspaceDir = "./.purplepanther/workspaces"
	}
	if opts.CheckName == "" {
		opts.CheckName = cfg.GitHubCheckName
	}
	if opts.AICheckName == "" {
		opts.AICheckName = cfg.GitHubAICheckName
	}
	if opts.VerificationCheckName == "" {
		opts.VerificationCheckName = cfg.GitHubVerificationCheckName
	}
	if opts.VerificationCheckName == "" {
		opts.VerificationCheckName = "PurplePanther Verification"
	}
	if opts.PublicURL == "" {
		opts.PublicURL = cfg.PublicURL
	}
	if opts.DemoRoot == "" {
		opts.DemoRoot = cfg.DemoRoot
	}
	if cfg.Enforce {
		opts.Enforce = true
	}
	if err := os.MkdirAll(opts.WorkspaceDir, 0o750); err != nil {
		return fmt.Errorf("create workspace directory: %w", err)
	}

	w := &worker{cfg: cfg, opts: opts, st: st, log: log, id: id}
	poll := time.NewTicker(cfg.WorkerPollInterval)
	defer poll.Stop()
	reap := time.NewTicker(time.Minute)
	defer reap.Stop()
	retention := time.NewTicker(6 * time.Hour)
	defer retention.Stop()
	graphBackfill := time.NewTicker(15 * time.Second)
	defer graphBackfill.Stop()
	outboxPoll := time.NewTicker(2 * time.Second)
	defer outboxPoll.Stop()
	osvSync := time.NewTicker(6 * time.Hour)
	defer osvSync.Stop()
	enqueueOSVSync := func() {
		payload := []byte(`{}`)
		bucket := time.Now().UTC().Format("2006010215")
		if _, err := st.EnqueueJob(ctx, "osv.sync", payload, "osv-sync:"+bucket); err != nil {
			log.Error("enqueue osv sync failed", "error", err)
		}
	}
	enqueueOSVSync()
	if cfg.ScheduledScanInterval > 0 {
		enqueueScheduledScans := func() {
			if err := w.enqueueScheduledScans(ctx, log); err != nil {
				log.Error("enqueue scheduled scans failed", "error", err)
			}
		}
		enqueueScheduledScans()
		scheduledScans := time.NewTicker(cfg.ScheduledScanInterval)
		defer scheduledScans.Stop()
		go func() {
			for {
				select {
				case <-ctx.Done():
					return
				case <-scheduledScans.C:
					enqueueScheduledScans()
				}
			}
		}()
	}

	log.Info("worker started", "worker_id", id)
	if w.opts.GitHub != nil {
		w.enqueueMissingRepositoryGraphs(ctx, log)
	}

	for {
		select {
		case <-ctx.Done():
			log.Info("worker stopped", "worker_id", id)
			return nil
		case <-graphBackfill.C:
			if w.opts.GitHub != nil {
				w.enqueueMissingRepositoryGraphs(ctx, log)
			}
		case <-outboxPoll.C:
			w.drainOutbox(ctx, log)
		case <-osvSync.C:
			enqueueOSVSync()
		case <-retention.C:
			stats, err := st.RunRetention(ctx, cfg.RetentionDays, cfg.AuditRetentionDays)
			if err != nil {
				log.Error("retention job failed", "error", err)
			} else {
				log.Info("retention job complete",
					"scan_runs", stats.ScanRuns,
					"jobs", stats.Jobs,
					"audit_events", stats.AuditEvents,
					"webhook_deliveries", stats.WebhookDeliveries,
					"user_sessions", stats.UserSessions,
					"repository_graphs", stats.RepositoryGraphs,
				)
			}
			if expired, err := st.ExpireRiskAcceptances(ctx); err != nil {
				log.Error("expire risk acceptances failed", "error", err)
			} else if expired > 0 {
				log.Info("expired finding decisions", "count", expired)
			}
		case <-reap.C:
			if count, err := st.ReapExpiredJobs(ctx); err != nil {
				log.Error("reap expired jobs", "error", err)
			} else if count > 0 {
				log.Warn("returned expired jobs to queue", "count", count)
			}
		case <-poll.C:
			for {
				job, err := st.ClaimJob(ctx, id, cfg.WorkerLease)
				if err != nil {
					log.Error("claim job", "error", err)
					break
				}
				if job == nil {
					break
				}
				w.run(ctx, job)
			}
		}
	}
}

func (w *worker) run(ctx context.Context, job *store.Job) {
	log := w.log.With("job_id", job.ID, "kind", job.Kind, "attempt", job.Attempts)
	log.Info("job started")

	jobCtx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()

	var err error
	switch job.Kind {
	case "noop":
		select {
		case <-jobCtx.Done():
			err = jobCtx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	case "scan.pull_request":
		err = w.runPullRequest(jobCtx, log, job)
	case "scan.demo":
		err = w.runDemo(jobCtx, log, job)
	case "scan.repository":
		err = w.runRepositoryScan(jobCtx, log, job)
	case "graph.repository":
		err = w.runRepositoryGraph(jobCtx, log, job)
	case "osv.sync":
		err = w.runOSVSync(jobCtx, log)
	case "remediate.pull_request":
		err = w.runRemediation(jobCtx, log, job)
	case "ai_sast":
		err = errors.New("standalone ai_sast jobs are not implemented yet")
	default:
		err = fmt.Errorf("unknown job kind %q", job.Kind)
	}

	if err != nil {
		if failErr := w.st.FailJob(context.WithoutCancel(ctx), job.ID, w.id, err.Error()); failErr != nil {
			log.Error("record job failure", "error", failErr)
		}
		log.Error("job failed", "error", err)
		return
	}
	if err := w.st.CompleteJob(context.WithoutCancel(ctx), job.ID, w.id); err != nil {
		log.Error("complete job", "error", err)
		return
	}
	log.Info("job succeeded")
}

func (w *worker) runPullRequest(ctx context.Context, log *slog.Logger, job *store.Job) (retErr error) {
	if w.opts.GitHub == nil {
		return errors.New("GitHub App is not configured")
	}
	if w.opts.Secrets == nil {
		return errors.New("deterministic secrets scanner is not configured")
	}
	var payload jobs.ScanPullRequest
	if err := json.Unmarshal(job.Payload, &payload); err != nil {
		return fmt.Errorf("decode scan payload: %w", err)
	}
	if payload.Owner == "" || payload.Repo == "" || payload.HeadSHA == "" || payload.InstallationID == 0 {
		return errors.New("scan payload is missing repository, revision, or installation")
	}
	if stale, staleErr := w.st.HasNewerPullRequestRevision(ctx, payload.RepositoryID, payload.Number, payload.HeadSHA, job.CreatedAt); staleErr != nil {
		return staleErr
	} else if stale {
		log.Info("skipping superseded pull request scan before start", "number", payload.Number, "head_sha", payload.HeadSHA)
		return nil
	}
	if count, err := w.st.ExpireRiskAcceptances(ctx); err != nil {
		log.Warn("expire risk acceptances before scan failed", "error", err)
	} else if count > 0 {
		log.Info("expired finding decisions before scan", "count", count)
	}

	scanRunID, err := w.st.CreateScanRun(ctx, payload.OrganizationID, payload.RepositoryID, "pull_request", payload.BaseSHA, payload.HeadSHA)
	if err != nil {
		return err
	}
	blockPolicy, policyErr := w.st.GetBlockingPolicy(ctx, payload.OrganizationID)
	if policyErr != nil {
		log.Warn("load organization blocking policy failed", "error", policyErr)
	}
	repoSettings := store.RepositorySettings{}
	if settings, settingsErr := w.st.GetRepositorySettings(ctx, payload.RepositoryID); settingsErr == nil {
		repoSettings = settings
	} else {
		log.Warn("load repository settings failed", "error", settingsErr)
	}
	enforce, severityThreshold, blockAISast := resolveBlockingPolicy(w.opts.Enforce, blockPolicy, repoSettings)
	scanStatus := "succeeded"
	scanOutcome := "clean"
	var scanErr string
	scanCoverage := map[string]any{}
	defer func() {
		if retErr != nil {
			scanStatus = "failed"
			scanOutcome = "error"
			if scanErr == "" {
				scanErr = retErr.Error()
			}
		}
		if updateErr := w.st.UpdateScanRun(context.WithoutCancel(ctx), scanRunID, scanStatus, scanOutcome, marshalScanCoverage(scanCoverage), scanErr); updateErr != nil {
			log.Error("update scan run failed", "error", updateErr)
		}
	}()

	token, _, err := w.opts.GitHub.InstallationToken(ctx, payload.InstallationID)
	if err != nil {
		scanStatus, scanOutcome, scanErr = "failed", "error", err.Error()
		return fmt.Errorf("get installation token: %w", err)
	}

	externalID := fmt.Sprintf("purplepanther:pr:%s:%d:%s:security", payload.Owner+"/"+payload.Repo, payload.Number, payload.HeadSHA)
	detailsURL := strings.TrimRight(w.opts.PublicURL, "/") + "/#findings"
	checkID, err := w.opts.GitHub.EnsureCheckRun(ctx, payload.Owner, payload.Repo, token, github.CheckRunRequest{
		Name:       w.opts.CheckName,
		HeadSHA:    payload.HeadSHA,
		DetailsURL: detailsURL,
		ExternalID: externalID,
		Status:     "in_progress",
		StartedAt:  time.Now().UTC().Format(time.RFC3339),
		Output: &github.CheckOutput{
			Title:   "PurplePanther Security",
			Summary: "Scanning the pull request revision...",
		},
	})
	if err != nil {
		scanStatus, scanOutcome, scanErr = "failed", "error", err.Error()
		return fmt.Errorf("ensure security check: %w", err)
	}

	diff, err := w.opts.GitHub.PullRequestDiff(ctx, payload.Owner, payload.Repo, payload.Number, token)
	if err != nil {
		_ = w.finishCheck(ctx, log, payload, token, checkID, "neutral", "Scan could not start", err.Error(), nil)
		scanStatus, scanOutcome, scanErr = "failed", "error", err.Error()
		return fmt.Errorf("fetch pull request diff: %w", err)
	}

	workspace := filepath.Join(w.opts.WorkspaceDir, job.ID)
	defer os.RemoveAll(workspace)
	revisionSource, err := w.fetchPullRequestRevisionWorkspace(ctx, log, payload.Owner, payload.Repo, payload.Number, payload.HeadSHA, payload.HeadRepoOwner, payload.HeadRepoName, payload.HeadRepoFull, token, workspace)
	if err != nil {
		scanStatus, scanOutcome, scanErr = "failed", "error", err.Error()
		_ = w.finishCheck(ctx, log, payload, token, checkID, "neutral", "Scan could not start", err.Error(), nil)
		return fmt.Errorf("fetch pull request head revision: %w", err)
	}
	scanCoverage["revision_source"] = revisionSource
	baseFullName := payload.Owner + "/" + payload.Repo
	if payload.HeadRepoFull != "" && !strings.EqualFold(payload.HeadRepoFull, baseFullName) {
		scanCoverage["fork"] = map[string]any{"head_repo": payload.HeadRepoFull}
	} else if strings.HasPrefix(revisionSource, "fork") {
		scanCoverage["fork"] = map[string]any{"head_repo": payload.HeadRepoFull, "source": revisionSource}
	}

	secretResult, secretErr := w.opts.Secrets.Scan(ctx, scanner.Request{
		RepoPath:     workspace,
		BaseRevision: payload.BaseSHA,
		HeadRevision: payload.HeadSHA,
		Diff:         diff,
		ConfigPath:   w.opts.BetterleaksConfig,
		HMACKey:      w.cfg.SecretHMACKey,
	})
	if secretErr != nil {
		scanStatus, scanOutcome, scanErr = "failed", "error", secretErr.Error()
		_ = w.finishCheck(ctx, log, payload, token, checkID, "neutral", "Secrets scan failed", secretErr.Error(), nil)
		return fmt.Errorf("secrets scan: %w", secretErr)
	}
	w.recordSecretsScanCoverage(scanCoverage, secretResult)

	secretCount := 0
	existingBaselineCount := 0
	maxSeverityFound := ""
	for _, finding := range secretResult.Findings {
		existing, baseErr := w.st.FindingFromRepositoryBaseline(ctx, payload.RepositoryID, "betterleaks", finding.Fingerprint)
		if baseErr != nil {
			return fmt.Errorf("check secret baseline: %w", baseErr)
		}
		if existing {
			existingBaselineCount++
			continue
		}
		maxSeverityFound = higherSeverity(maxSeverityFound, finding.Severity)
		evidence, _ := json.Marshal(finding.Evidence)
		_, err := w.st.UpsertFinding(ctx, payload.OrganizationID, payload.RepositoryID, scanRunID, payload.HeadSHA, store.FindingRecord{
			Engine:      "betterleaks",
			Fingerprint: finding.Fingerprint,
			Title:       finding.Title,
			Description: finding.Message,
			Severity:    finding.Severity,
			Confidence:  finding.Confidence,
			Path:        finding.Path,
			StartLine:   finding.StartLine,
			EndLine:     finding.EndLine,
			Evidence:    evidence,
		})
		if err != nil {
			return fmt.Errorf("store secret finding: %w", err)
		}
		secretCount++
	}

	secretConclusion := "success"
	secretSummary := "No secrets findings on this revision."
	coverageComplete := true
	if secretCount > 0 {
		secretConclusion = "neutral"
		secretSummary = fmt.Sprintf("%d secrets findings on this revision.", secretCount)
	}
	if secretResult.Outcome == scanner.OutcomeIncomplete || secretResult.Outcome == scanner.OutcomeTimeout || secretResult.Outcome == scanner.OutcomeError {
		secretConclusion = "neutral"
		secretSummary = fmt.Sprintf("Secrets scan coverage is incomplete (%s).", secretResult.Outcome)
		scanOutcome = "incomplete"
		coverageComplete = false
	}
	if secretCount > 0 {
		scanOutcome = "findings"
	}
	supply, supplyErr := w.runSupplyChain(ctx, log, payload.OrganizationID, payload.RepositoryID, scanRunID, payload.HeadSHA, workspace)
	w.recordSupplyScanCoverage(scanCoverage, supply, supplyErr)
	if supplyErr != nil {
		log.Error("supply chain analysis failed", "error", supplyErr)
		secretConclusion = "neutral"
		secretSummary += " Supply-chain analysis is incomplete."
		scanOutcome = "incomplete"
		coverageComplete = false
	} else {
		secretSummary += fmt.Sprintf(" %d dependencies, %d advisories, %d license findings.", supply.Dependencies, supply.Advisories, supply.LicenseFindings)
		if supply.Advisories+supply.LicenseFindings > 0 {
			secretConclusion = "neutral"
			scanOutcome = "findings"
		}
		if !supply.CoverageComplete {
			secretConclusion = "neutral"
			secretSummary += fmt.Sprintf(" Supply-chain coverage is incomplete (%d limitation(s)).", supply.Limitations)
			scanOutcome = "incomplete"
			coverageComplete = false
		}
		maxSeverityFound = higherSeverity(maxSeverityFound, supply.MaxSeverity)
	}
	if enforce {
		secretConclusion = securityCheckConclusion(secretConclusion, coverageComplete, maxSeverityFound, severityThreshold, secretResult.Outcome)
		secretSummary += fmt.Sprintf(" Blocking policy active at %s severity or above; require this check in GitHub branch protection or a ruleset to block merges.", severityThreshold)
	} else {
		secretSummary += " Advisory mode; this check does not block merges."
	}
	if stale, staleErr := w.st.HasNewerPullRequestRevision(ctx, payload.RepositoryID, payload.Number, payload.HeadSHA, job.CreatedAt); staleErr == nil && stale {
		scanStatus, scanOutcome, scanErr = "cancelled", "superseded", "superseded by a newer pull request revision"
		log.Info("skipping superseded pull request scan before publication", "number", payload.Number, "head_sha", payload.HeadSHA)
		return nil
	}
	if err := w.finishCheck(ctx, log, payload, token, checkID, secretConclusion, "PurplePanther Security", secretSummary, annotations(secretResult.Findings)); err != nil {
		scanStatus, scanOutcome, scanErr = "failed", "error", err.Error()
		return err
	}

	aiFindingCount := 0
	aiExternalID := fmt.Sprintf("purplepanther:pr:%s:%d:%s:ai-sast", payload.Owner+"/"+payload.Repo, payload.Number, payload.HeadSHA)
	aiRuntime := w.aiRuntime(ctx, payload.OrganizationID)
	if aiRuntime == nil && blockAISast {
		aiCheckID, checkErr := w.opts.GitHub.EnsureCheckRun(ctx, payload.Owner, payload.Repo, token, github.CheckRunRequest{
			Name:       w.opts.AICheckName,
			HeadSHA:    payload.HeadSHA,
			DetailsURL: detailsURL,
			ExternalID: aiExternalID,
			Status:     "in_progress",
			StartedAt:  time.Now().UTC().Format(time.RFC3339),
			Output: &github.CheckOutput{
				Title:   "PurplePanther AI SAST",
				Summary: "Checking AI SAST policy...",
			},
		})
		if checkErr != nil {
			log.Error("ensure AI check failed", "error", checkErr)
		} else {
			_ = w.finishAICheck(ctx, log, payload, token, aiCheckID, "failure", "AI SAST unavailable", "AI SAST blocking is enabled, but no model is configured.", nil)
		}
	} else if aiRuntime != nil {
		guidance, guidanceErr := w.st.EffectiveReviewGuidance(ctx, payload.OrganizationID, payload.RepositoryID)
		if guidanceErr != nil {
			log.Warn("load review guidance failed", "error", guidanceErr)
		}
		aiRunID, runErr := w.st.CreateAIRun(ctx, scanRunID, aiRuntime.Provider, aiRuntime.Model, "sast-discovery+verification", "v2", "")
		if runErr != nil {
			log.Error("create AI run failed", "error", runErr)
		}
		aiResult, aiErr := aiRuntime.Analyzer.Analyze(ctx, aisast.Request{
			RepoRoot:           workspace,
			Revision:           payload.HeadSHA,
			Diff:               diff,
			ReviewFocus:        guidance.ReviewFocus,
			ReviewInstructions: guidance.ReviewInstructions,
			IgnoreInstructions: guidance.IgnoreInstructions,
			IgnoredPaths:       guidance.IgnoredPaths,
		})
		if aiRunID != "" {
			status := "succeeded"
			message := ""
			if aiErr != nil {
				status = "failed"
				message = aiErr.Error()
			}
			_ = w.st.FinishAIRun(ctx, aiRunID, status, message, aiResult.InputTokens, aiResult.OutputTokens, w.aiCost(aiResult.InputTokens, aiResult.OutputTokens))
		}
		aiCheckID, checkErr := w.opts.GitHub.EnsureCheckRun(ctx, payload.Owner, payload.Repo, token, github.CheckRunRequest{
			Name:       w.opts.AICheckName,
			HeadSHA:    payload.HeadSHA,
			DetailsURL: detailsURL,
			ExternalID: aiExternalID,
			Status:     "in_progress",
			StartedAt:  time.Now().UTC().Format(time.RFC3339),
			Output: &github.CheckOutput{
				Title:   "PurplePanther AI SAST",
				Summary: "Analyzing the pull request revision...",
			},
		})
		if checkErr != nil {
			log.Error("ensure AI check failed", "error", checkErr)
		} else {
			if aiErr != nil {
				if blockAISast {
					_ = w.finishAICheck(ctx, log, payload, token, aiCheckID, "failure", "AI SAST unavailable", "AI SAST blocking is enabled, but analysis was unavailable: "+aiErr.Error(), nil)
				} else {
					_ = w.finishAICheck(ctx, log, payload, token, aiCheckID, "neutral", "AI SAST unavailable", aiErr.Error(), nil)
				}
			} else {
				aiMaxSeverity := ""
				for _, finding := range aiResult.Findings {
					fingerprint := aiFingerprint(finding)
					existing, baseErr := w.st.FindingFromRepositoryBaseline(ctx, payload.RepositoryID, "ai_sast", fingerprint)
					if baseErr != nil {
						log.Warn("check AI finding baseline failed", "error", baseErr)
					} else if existing {
						existingBaselineCount++
						continue
					}
					aiMaxSeverity = higherSeverity(aiMaxSeverity, finding.Severity)
					evidence, _ := json.Marshal(map[string]any{
						"evidence_digest": digest(finding.Evidence),
						"exploitability":  finding.Exploitability,
						"remediation":     finding.Remediation,
						"limitations":     aiResult.Limitations,
					})
					_, err := w.st.UpsertFinding(ctx, payload.OrganizationID, payload.RepositoryID, scanRunID, payload.HeadSHA, store.FindingRecord{
						Engine:      "ai_sast",
						Fingerprint: fingerprint,
						Title:       finding.Title,
						Description: finding.Description,
						Severity:    finding.Severity,
						Confidence:  finding.Confidence,
						CWE:         finding.CWE,
						Path:        finding.Path,
						StartLine:   finding.StartLine,
						EndLine:     finding.EndLine,
						Evidence:    evidence,
					})
					if err != nil {
						log.Error("store AI finding failed", "error", err)
						continue
					}
					aiFindingCount++
				}
				if aiFindingCount > 0 {
					scanOutcome = "findings"
				}
				aiConclusion, aiSummary := aiCheckOutcome(aiFindingCount, aiMaxSeverity, severityThreshold, blockAISast)
				_ = w.finishAICheck(ctx, log, payload, token, aiCheckID, aiConclusion, "PurplePanther AI SAST", aiSummary, aiAnnotations(aiResult.Findings))
			}
		}
	}

	verification := w.runPullRequestVerification(ctx, log, payload, token, scanRunID, scanCoverage, workspace)
	w.recordScanAttribution(ctx, log, scanCoverage, scanRunID, 0, existingBaselineCount, "pull_request")

	if stale, staleErr := w.st.HasNewerPullRequestRevision(ctx, payload.RepositoryID, payload.Number, payload.HeadSHA, job.CreatedAt); staleErr == nil && stale {
		scanStatus, scanOutcome, scanErr = "cancelled", "superseded", "superseded by a newer pull request revision"
		log.Info("skipping superseded pull request comment", "number", payload.Number, "head_sha", payload.HeadSHA)
		return nil
	}
	w.publishPRComment(ctx, log, payload, scanRunID, token, verification)

	w.sendNotification(ctx, log, notify.Event{
		Type:       "pull_request_scan",
		Repository: payload.Owner + "/" + payload.Repo,
		Revision:   payload.HeadSHA,
		ScanRunID:  scanRunID,
		URL:        strings.TrimRight(w.opts.PublicURL, "/") + "/#findings",
		Findings:   secretCount + supply.Advisories + supply.LicenseFindings + aiFindingCount,
		Summary:    fmt.Sprintf("PR #%d scanned: %d secret, %d dependency, %d license, %d AI findings.", payload.Number, secretCount, supply.Advisories, supply.LicenseFindings, aiFindingCount),
	})
	return nil
}

func (w *worker) profileRepository(ctx context.Context, log *slog.Logger, organizationID, repositoryID, scanRunID, revision, root string) {
	profile, err := discovery.Analyze(root)
	if err != nil {
		log.Warn("repository discovery failed", "error", err)
		return
	}
	data, err := json.Marshal(profile)
	if err != nil {
		log.Warn("encode repository profile failed", "error", err)
		return
	}
	if err := w.st.SaveRepositoryProfile(ctx, organizationID, repositoryID, scanRunID, revision, data); err != nil {
		log.Warn("save repository profile failed", "error", err)
		return
	}
	log.Info("repository profile stored",
		"languages", len(profile.Languages),
		"package_managers", len(profile.PackageManagers),
		"projects", len(profile.Projects),
		"manifests", len(profile.Manifests),
	)
}

func (w *worker) graphRepository(ctx context.Context, log *slog.Logger, organizationID, repositoryID, scanRunID, revision, root string) error {
	snapshot, err := codegraph.Build(root, revision)
	if err != nil {
		log.Warn("repository graph failed", "error", err)
		return err
	}
	data, err := json.Marshal(snapshot)
	if err != nil {
		log.Warn("encode repository graph failed", "error", err)
		return err
	}
	if err := w.st.SaveRepositoryGraph(ctx, organizationID, repositoryID, scanRunID, revision, data); err != nil {
		log.Warn("save repository graph failed", "error", err)
		return err
	}
	log.Info("repository graph stored",
		"nodes", snapshot.Stats.Nodes,
		"edges", snapshot.Stats.Edges,
		"subsystems", snapshot.Stats.Subsystems,
		"files_indexed", snapshot.Stats.FilesIndexed,
	)
	return nil
}

const graphBackfillBatchSize = 5

func (w *worker) enqueueScheduledScans(ctx context.Context, log *slog.Logger) error {
	if w.opts.GitHub == nil {
		return nil
	}
	limit := w.cfg.ScheduledScanLimit
	if limit <= 0 {
		limit = 100
	}
	targets, err := w.st.ListRepositoriesForScheduledScan(ctx, limit)
	if err != nil {
		return err
	}
	queued := 0
	for _, target := range targets {
		payload, err := json.Marshal(jobs.ScanRepository{
			OrganizationID: target.OrganizationID,
			RepositoryID:   target.ID,
			InstallationID: target.InstallationID,
			Owner:          target.Owner,
			Repo:           target.Name,
			Ref:            target.DefaultBranch,
		})
		if err != nil {
			log.Warn("encode scheduled scan payload failed", "repository", target.FullName, "error", err)
			continue
		}
		jobID, err := w.st.EnqueueJob(ctx, "scan.repository", payload, "scheduled-scan:"+target.ID)
		if err != nil {
			log.Warn("enqueue scheduled scan failed", "repository", target.FullName, "error", err)
			continue
		}
		if jobID != "" {
			queued++
		}
	}
	if queued > 0 {
		log.Info("scheduled repository scans queued", "count", queued)
	}
	return nil
}

// enqueueMissingRepositoryGraphs keeps up to graphBackfillBatchSize map jobs in
// flight so every connected repository receives its own graph even before it
// has been scanned.
func (w *worker) enqueueMissingRepositoryGraphs(ctx context.Context, log *slog.Logger) {
	active, err := w.st.CountActiveRepositoryGraphJobs(ctx)
	if err != nil {
		log.Error("count active repository graph jobs failed", "error", err)
		return
	}
	slots := graphBackfillBatchSize - active
	if slots <= 0 {
		return
	}
	targets, err := w.st.ListRepositoriesWithoutGraph(ctx, slots, codegraph.ExtractorVersion)
	if err != nil {
		log.Error("list repositories without graph failed", "error", err)
		return
	}
	for _, target := range targets {
		payload, err := json.Marshal(jobs.ScanRepository{
			OrganizationID: target.OrganizationID,
			RepositoryID:   target.ID,
			InstallationID: target.InstallationID,
			Owner:          target.Owner,
			Repo:           target.Name,
			Ref:            target.DefaultBranch,
		})
		if err != nil {
			log.Error("encode repository graph payload failed", "repository", target.FullName, "error", err)
			continue
		}
		dedupe := fmt.Sprintf("repo-graph:%s:%s", target.ID, target.DefaultBranch)
		jobID, err := w.st.EnqueueJob(ctx, "graph.repository", payload, dedupe)
		if err != nil {
			log.Error("enqueue repository graph failed", "repository", target.FullName, "error", err)
			continue
		}
		if jobID != "" {
			log.Info("repository graph queued", "repository", target.FullName, "job_id", jobID)
		}
	}
}

func (w *worker) runRepositoryGraph(ctx context.Context, log *slog.Logger, job *store.Job) error {
	if w.opts.GitHub == nil {
		return errors.New("GitHub App is not configured")
	}
	var payload jobs.ScanRepository
	if err := json.Unmarshal(job.Payload, &payload); err != nil {
		return fmt.Errorf("decode repository graph payload: %w", err)
	}
	if payload.Owner == "" || payload.Repo == "" || payload.InstallationID == 0 || payload.RepositoryID == "" || payload.OrganizationID == "" {
		return errors.New("repository graph payload is missing repository, installation, or organization")
	}
	token, _, err := w.opts.GitHub.InstallationToken(ctx, payload.InstallationID)
	if err != nil {
		return fmt.Errorf("get installation token: %w", err)
	}
	commitSHA := payload.CommitSHA
	if commitSHA == "" {
		ref := payload.Ref
		if ref == "" {
			ref = "HEAD"
		}
		commitSHA, err = w.opts.GitHub.CommitSHA(ctx, payload.Owner, payload.Repo, ref, token)
		if err != nil {
			return fmt.Errorf("resolve repository revision: %w", err)
		}
	}

	workspace := filepath.Join(w.opts.WorkspaceDir, job.ID)
	defer os.RemoveAll(workspace)
	if err := os.MkdirAll(workspace, 0o750); err != nil {
		return fmt.Errorf("create workspace: %w", err)
	}
	tarball, err := os.CreateTemp("", "purplepanther-graph-*.tar.gz")
	if err != nil {
		return fmt.Errorf("create tarball temp file: %w", err)
	}
	tarballPath := tarball.Name()
	defer os.Remove(tarballPath)
	if err := w.opts.GitHub.DownloadTarball(ctx, payload.Owner, payload.Repo, commitSHA, token, tarball); err != nil {
		tarball.Close()
		return fmt.Errorf("download repository tarball: %w", err)
	}
	if err := tarball.Close(); err != nil {
		return fmt.Errorf("close tarball: %w", err)
	}
	archive, err := os.Open(tarballPath)
	if err != nil {
		return fmt.Errorf("open tarball: %w", err)
	}
	extractErr := fetch.ExtractTarGz(archive, workspace, fetch.DefaultLimits)
	archive.Close()
	if extractErr != nil {
		return fmt.Errorf("extract repository tarball: %w", extractErr)
	}
	if err := w.graphRepository(ctx, log, payload.OrganizationID, payload.RepositoryID, "", commitSHA, workspace); err != nil {
		return err
	}
	log.Info("repository graph complete",
		"repository", payload.Owner+"/"+payload.Repo,
		"revision", commitSHA,
	)
	return nil
}

type supplySummary struct {
	Dependencies       int
	Advisories         int
	LicenseFindings    int
	SBOMs              int
	MaxSeverity        string
	CoverageComplete   bool
	Limitations        int
	SyftMetadata       scanExecutionMetadata
	OSVScannerMetadata scanExecutionMetadata
}

// inventoryCoverageComplete reports whether the dependency parser found
// supported files without reporting unpinned or unsupported coverage gaps.
func inventoryCoverageComplete(inventory sca.Inventory) bool {
	return len(inventory.Limitations) == 0
}

func (w *worker) runSupplyChain(ctx context.Context, log *slog.Logger, organizationID, repositoryID, scanRunID, revision, workspace string) (supplySummary, error) {
	inventory, err := sca.Analyze(workspace)
	if err != nil {
		return supplySummary{}, err
	}
	inventory, syftMetadata := w.enrichInventoryWithSyftDetailed(ctx, log, inventory, workspace)
	osvFindings, osvMetadata := w.runOSVScanner(ctx, log, workspace)
	for _, limitation := range osvMetadata.Limitations {
		if limitation == "" {
			continue
		}
		duplicate := false
		for _, existing := range inventory.Limitations {
			if existing == limitation {
				duplicate = true
				break
			}
		}
		if !duplicate {
			inventory.Limitations = append(inventory.Limitations, limitation)
		}
	}
	inventory, osvMatches := mergeOSVScannerFindings(inventory, osvFindings)
	advisories, err := w.loadAdvisories(ctx)
	if err != nil {
		return supplySummary{}, err
	}
	matches := mergeAdvisoryMatches(sca.Match(inventory, advisories), osvMatches)
	licensePolicy := licensepolicy.DefaultPolicy()
	if settings, settingsErr := w.st.GetRepositorySettings(ctx, repositoryID); settingsErr == nil {
		licensePolicy.Deny = settings.DeniedLicenses
	}
	licenseFindings := licensepolicy.Evaluate(inventory, licensePolicy)
	maxSeverity := ""
	for _, match := range matches {
		maxSeverity = higherSeverity(maxSeverity, match.Advisory.Severity)
	}
	for _, finding := range licenseFindings {
		maxSeverity = higherSeverity(maxSeverity, finding.Severity)
	}

	coverage, _ := json.Marshal(map[string]any{
		"files":       inventory.Files,
		"limitations": inventory.Limitations,
	})
	snapshotID, err := w.st.CreateDependencySnapshot(ctx, organizationID, repositoryID, scanRunID, revision, coverage)
	if err != nil {
		return supplySummary{}, err
	}

	packageIDs := map[string]string{}
	for _, pkg := range inventory.Packages {
		packageID, err := w.st.UpsertPackage(ctx, store.PackageRecord{
			Ecosystem:  pkg.Ecosystem,
			Name:       pkg.Name,
			Version:    pkg.Version,
			PURL:       pkg.PURL,
			Scope:      pkg.Scope,
			SourceFile: pkg.SourceFile,
			Direct:     pkg.Direct,
		})
		if err != nil {
			return supplySummary{}, err
		}
		packageIDs[pkg.Ecosystem+"|"+pkg.Name+"|"+pkg.Version] = packageID
		if err := w.st.AddSnapshotPackage(ctx, snapshotID, packageID, pkg.Scope, pkg.SourceFile, pkg.Direct); err != nil {
			return supplySummary{}, err
		}
	}

	for _, match := range matches {
		packageID := packageIDs[match.Package.Ecosystem+"|"+match.Package.Name+"|"+match.Package.Version]
		if packageID == "" {
			continue
		}
		if err := w.st.UpsertAdvisory(ctx, match.Advisory.ID, match.Advisory.Title, match.Advisory.Summary, match.Advisory.Severity, match.Advisory.Affected, match.Advisory.FixedVersion, match.Advisory.Aliases); err != nil {
			return supplySummary{}, err
		}
		evidence, _ := json.Marshal(map[string]any{
			"advisory_id":   match.Advisory.ID,
			"fixed_version": match.Advisory.FixedVersion,
			"aliases":       match.Advisory.Aliases,
			"package":       match.Package.PURL,
			"ecosystem":     match.Package.Ecosystem,
			"name":          match.Package.Name,
			"version":       match.Package.Version,
			"source_file":   match.Package.SourceFile,
		})
		matcherVersion := match.MatcherVersion
		if matcherVersion == "" {
			matcherVersion = "fixture-v1"
		}
		if err := w.st.InsertAdvisoryMatch(ctx, snapshotID, packageID, match.Advisory.ID, matcherVersion, evidence); err != nil {
			return supplySummary{}, err
		}
		_, err := w.st.UpsertFinding(ctx, organizationID, repositoryID, scanRunID, revision, store.FindingRecord{
			Engine:      "sca",
			Fingerprint: "sca:" + match.Advisory.ID + ":" + match.Package.PURL,
			Title:       match.Advisory.Title,
			Description: match.Advisory.Summary,
			Severity:    match.Advisory.Severity,
			Path:        match.Package.SourceFile,
			StartLine:   1,
			EndLine:     1,
			Evidence:    evidence,
		})
		if err != nil {
			return supplySummary{}, err
		}
	}

	for _, finding := range licenseFindings {
		packageID := packageIDs[finding.Package.Ecosystem+"|"+finding.Package.Name+"|"+finding.Package.Version]
		if packageID == "" {
			continue
		}
		evidence, _ := json.Marshal(map[string]any{
			"license":     finding.License,
			"reason":      finding.Reason,
			"status":      finding.Status,
			"package":     finding.Package.PURL,
			"ecosystem":   finding.Package.Ecosystem,
			"name":        finding.Package.Name,
			"version":     finding.Package.Version,
			"source_file": finding.Package.SourceFile,
		})
		provenance := "declared"
		if finding.License == "" {
			provenance = "missing"
		}
		if err := w.st.InsertLicenseFinding(ctx, snapshotID, packageID, finding.License, finding.License, finding.Status, provenance, evidence); err != nil {
			return supplySummary{}, err
		}
		_, err := w.st.UpsertFinding(ctx, organizationID, repositoryID, scanRunID, revision, store.FindingRecord{
			Engine:      "license",
			Fingerprint: "license:" + finding.Package.PURL + ":" + finding.Status,
			Title:       "License policy: " + finding.Status,
			Description: finding.Reason,
			Severity:    finding.Severity,
			Path:        finding.Package.SourceFile,
			StartLine:   1,
			EndLine:     1,
			Evidence:    evidence,
		})
		if err != nil {
			return supplySummary{}, err
		}
	}

	cdx, err := sbom.CycloneDX(inventory, revision)
	if err != nil {
		return supplySummary{}, err
	}
	spdx, err := sbom.SPDX(inventory, revision)
	if err != nil {
		return supplySummary{}, err
	}
	sboms := 0
	for _, artifact := range []struct {
		format  string
		spec    string
		content []byte
	}{
		{sbom.CycloneDXJSON, "1.6", cdx},
		{sbom.SPDXJSON, "2.3", spdx},
	} {
		digest := sha256.Sum256(artifact.content)
		if _, err := w.st.StoreSBOM(ctx, organizationID, repositoryID, scanRunID, artifact.format, artifact.spec, hex.EncodeToString(digest[:]), int64(len(artifact.content)), artifact.content); err != nil {
			return supplySummary{}, err
		}
		sboms++
	}

	w.enqueueMissingOSVDatabaseSync(ctx, log, inventory)
	log.Info("supply chain analysis complete",
		"dependencies", len(inventory.Packages),
		"advisories", len(matches),
		"license_findings", len(licenseFindings),
		"sboms", sboms,
	)
	return supplySummary{
		Dependencies:       len(inventory.Packages),
		Advisories:         len(matches),
		LicenseFindings:    len(licenseFindings),
		SBOMs:              sboms,
		MaxSeverity:        maxSeverity,
		CoverageComplete:   inventoryCoverageComplete(inventory),
		Limitations:        len(inventory.Limitations),
		SyftMetadata:       syftMetadata,
		OSVScannerMetadata: osvMetadata,
	}, nil
}

func (w *worker) runDemo(ctx context.Context, log *slog.Logger, job *store.Job) (retErr error) {
	if w.opts.Secrets == nil {
		return errors.New("deterministic secrets scanner is not configured")
	}
	var payload jobs.ScanDemo
	if err := json.Unmarshal(job.Payload, &payload); err != nil {
		return fmt.Errorf("decode demo payload: %w", err)
	}
	root, err := filepath.Abs(w.opts.DemoRoot)
	if err != nil {
		return err
	}
	target, err := filepath.Abs(payload.Path)
	if err != nil {
		return err
	}
	rel, err := filepath.Rel(root, target)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return fmt.Errorf("demo path is outside the configured demo root")
	}
	if info, err := os.Stat(target); err != nil || !info.IsDir() {
		return fmt.Errorf("demo path is not a directory")
	}
	if count, err := w.st.ExpireRiskAcceptances(ctx); err != nil {
		log.Warn("expire risk acceptances before demo scan failed", "error", err)
	} else if count > 0 {
		log.Info("expired finding decisions before demo scan", "count", count)
	}

	scanRunID, err := w.st.CreateScanRun(ctx, payload.OrganizationID, payload.RepositoryID, "demo", "", payload.Revision)
	if err != nil {
		return err
	}
	scanStatus, scanOutcome, scanErr := "succeeded", "clean", ""
	scanCoverage := map[string]any{}
	defer func() {
		if retErr != nil {
			scanStatus = "failed"
			scanOutcome = "error"
			if scanErr == "" {
				scanErr = retErr.Error()
			}
		}
		if updateErr := w.st.UpdateScanRun(context.WithoutCancel(ctx), scanRunID, scanStatus, scanOutcome, marshalScanCoverage(scanCoverage), scanErr); updateErr != nil {
			log.Error("update demo scan run failed", "error", updateErr)
		}
	}()
	w.profileRepository(ctx, log, payload.OrganizationID, payload.RepositoryID, scanRunID, payload.Revision, target)
	w.graphRepository(ctx, log, payload.OrganizationID, payload.RepositoryID, scanRunID, payload.Revision, target)

	secretResult, secretErr := w.opts.Secrets.Scan(ctx, scanner.Request{RepoPath: target, HMACKey: w.cfg.SecretHMACKey})
	if secretErr != nil {
		scanStatus, scanOutcome, scanErr = "failed", "error", secretErr.Error()
		return secretErr
	}
	w.recordSecretsScanCoverage(scanCoverage, secretResult)
	secretCount := 0
	for _, finding := range secretResult.Findings {
		evidence, _ := json.Marshal(finding.Evidence)
		if _, err := w.st.UpsertFinding(ctx, payload.OrganizationID, payload.RepositoryID, scanRunID, payload.Revision, store.FindingRecord{
			Engine:      "betterleaks",
			Fingerprint: finding.Fingerprint,
			Title:       finding.Title,
			Description: finding.Message,
			Severity:    finding.Severity,
			Confidence:  finding.Confidence,
			Path:        finding.Path,
			StartLine:   finding.StartLine,
			EndLine:     finding.EndLine,
			Evidence:    evidence,
		}); err != nil {
			return err
		}
		secretCount++
	}
	if secretCount > 0 {
		scanOutcome = "findings"
	}
	aiFindingCount := 0

	// A demo without a model still exercises the AI display path with a
	// clearly marked mock finding so the walkthrough is complete.
	if aiRuntime := w.aiRuntime(ctx, payload.OrganizationID); aiRuntime != nil {
		guidance, guidanceErr := w.st.EffectiveReviewGuidance(ctx, payload.OrganizationID, payload.RepositoryID)
		if guidanceErr != nil {
			log.Warn("load demo review guidance failed", "error", guidanceErr)
		}
		aiRunID, runErr := w.st.CreateAIRun(ctx, scanRunID, aiRuntime.Provider, aiRuntime.Model, "sast-discovery+verification", "v2", "")
		if runErr != nil {
			log.Error("create demo AI run failed", "error", runErr)
		}
		aiResult, aiErr := aiRuntime.Analyzer.Analyze(ctx, aisast.Request{
			RepoRoot:           target,
			Revision:           payload.Revision,
			ReviewFocus:        guidance.ReviewFocus,
			ReviewInstructions: guidance.ReviewInstructions,
			IgnoreInstructions: guidance.IgnoreInstructions,
			IgnoredPaths:       guidance.IgnoredPaths,
		})
		if aiRunID != "" {
			status := "succeeded"
			message := ""
			if aiErr != nil {
				status = "failed"
				message = aiErr.Error()
			}
			_ = w.st.FinishAIRun(ctx, aiRunID, status, message, aiResult.InputTokens, aiResult.OutputTokens, w.aiCost(aiResult.InputTokens, aiResult.OutputTokens))
		}
		if aiErr != nil {
			log.Warn("demo AI analysis unavailable", "error", aiErr)
		} else {
			for _, finding := range aiResult.Findings {
				evidence, _ := json.Marshal(map[string]any{
					"evidence_digest": digest(finding.Evidence),
					"exploitability":  finding.Exploitability,
					"remediation":     finding.Remediation,
					"limitations":     aiResult.Limitations,
				})
				if _, err := w.st.UpsertFinding(ctx, payload.OrganizationID, payload.RepositoryID, scanRunID, payload.Revision, store.FindingRecord{
					Engine:      "ai_sast",
					Fingerprint: aiFingerprint(finding),
					Title:       finding.Title,
					Description: finding.Description,
					Severity:    finding.Severity,
					Confidence:  finding.Confidence,
					CWE:         finding.CWE,
					Path:        finding.Path,
					StartLine:   finding.StartLine,
					EndLine:     finding.EndLine,
					Evidence:    evidence,
				}); err != nil {
					return err
				}
				aiFindingCount++
				scanOutcome = "findings"
			}
		}
	} else {
		guidance, guidanceErr := w.st.EffectiveReviewGuidance(ctx, payload.OrganizationID, payload.RepositoryID)
		if guidanceErr != nil {
			log.Warn("load demo review guidance failed", "error", guidanceErr)
		}
		mock := aisast.NewAnalyzer(&aisast.MockProvider{Response: `{"findings":[{"title":"SQL injection in demo handler","description":"The id query parameter is interpolated into a SQL statement.","cwe":"CWE-89","severity":"high","confidence":0.9,"path":"main.go","start_line":11,"end_line":12,"evidence":"demo fixture","exploitability":"An unauthenticated request controls id.","remediation":"Use a parameterized query."}],"limitations":["demo mock AI SAST finding; configure a model for a real evaluation"]}`}, aisast.ProviderConfig{Name: "demo", Model: "mock"})
		aiRunID, runErr := w.st.CreateAIRun(ctx, scanRunID, "demo", "mock", "sast-discovery", "v2", "")
		if runErr != nil {
			log.Error("create mock AI run failed", "error", runErr)
		}
		if result, err := mock.Analyze(ctx, aisast.Request{
			RepoRoot:           target,
			Revision:           payload.Revision,
			ReviewFocus:        guidance.ReviewFocus,
			ReviewInstructions: guidance.ReviewInstructions,
			IgnoreInstructions: guidance.IgnoreInstructions,
			IgnoredPaths:       guidance.IgnoredPaths,
		}); err == nil {
			if aiRunID != "" {
				_ = w.st.FinishAIRun(ctx, aiRunID, "succeeded", "", result.InputTokens, result.OutputTokens, 0)
			}
			for _, finding := range result.Findings {
				evidence, _ := json.Marshal(map[string]any{"demo": true, "limitations": result.Limitations})
				if _, err := w.st.UpsertFinding(ctx, payload.OrganizationID, payload.RepositoryID, scanRunID, payload.Revision, store.FindingRecord{
					Engine:      "ai_sast",
					Fingerprint: aiFingerprint(finding),
					Title:       finding.Title,
					Description: finding.Description,
					Severity:    finding.Severity,
					Confidence:  finding.Confidence,
					CWE:         finding.CWE,
					Path:        finding.Path,
					StartLine:   finding.StartLine,
					EndLine:     finding.EndLine,
					Evidence:    evidence,
				}); err != nil {
					return err
				}
				aiFindingCount++
				scanOutcome = "findings"
			}
		} else if aiRunID != "" {
			_ = w.st.FinishAIRun(ctx, aiRunID, "failed", err.Error(), 0, 0, 0)
		}
	}

	supply, supplyErr := w.runSupplyChain(ctx, log, payload.OrganizationID, payload.RepositoryID, scanRunID, payload.Revision, target)
	w.recordSupplyScanCoverage(scanCoverage, supply, supplyErr)
	if supplyErr != nil {
		log.Error("demo supply chain analysis failed", "error", supplyErr)
		scanOutcome = "incomplete"
	} else if !supply.CoverageComplete {
		log.Warn("demo supply chain coverage incomplete", "limitations", supply.Limitations)
		scanOutcome = "incomplete"
	}
	resolvedCount := 0
	if scanOutcome != "incomplete" {
		if count, err := w.st.ReconcileFindings(ctx, payload.RepositoryID, scanRunID, []string{"betterleaks", "sca", "license"}); err != nil {
			log.Error("reconcile demo findings failed", "error", err)
		} else {
			resolvedCount = int(count)
			if count > 0 {
				log.Info("marked unobserved deterministic findings remediated", "count", count)
			}
		}
	}
	w.recordScanAttribution(ctx, log, scanCoverage, scanRunID, resolvedCount, 0, "full")
	log.Info("demo scan complete", "secrets", secretCount, "dependencies", supply.Dependencies, "advisories", supply.Advisories, "licenses", supply.LicenseFindings, "sboms", supply.SBOMs)
	w.sendNotification(ctx, log, notify.Event{
		Type:       "demo_scan",
		Repository: "demo/purplepanther",
		Revision:   payload.Revision,
		ScanRunID:  scanRunID,
		URL:        strings.TrimRight(w.opts.PublicURL, "/") + "/#findings",
		Findings:   secretCount + supply.Advisories + supply.LicenseFindings + aiFindingCount,
		Summary:    fmt.Sprintf("Demo scan: %d secret, %d dependency, %d license, %d AI findings.", secretCount, supply.Advisories, supply.LicenseFindings, aiFindingCount),
	})
	return nil
}

func (w *worker) runRepositoryScan(ctx context.Context, log *slog.Logger, job *store.Job) (retErr error) {
	if w.opts.GitHub == nil {
		return errors.New("GitHub App is not configured")
	}
	if w.opts.Secrets == nil {
		return errors.New("deterministic secrets scanner is not configured")
	}
	var payload jobs.ScanRepository
	if err := json.Unmarshal(job.Payload, &payload); err != nil {
		return fmt.Errorf("decode repository scan payload: %w", err)
	}
	if payload.Owner == "" || payload.Repo == "" || payload.InstallationID == 0 || payload.RepositoryID == "" || payload.OrganizationID == "" {
		return errors.New("repository scan payload is missing repository, installation, or organization")
	}
	if count, err := w.st.ExpireRiskAcceptances(ctx); err != nil {
		log.Warn("expire risk acceptances before repository scan failed", "error", err)
	} else if count > 0 {
		log.Info("expired finding decisions before repository scan", "count", count)
	}

	token, _, err := w.opts.GitHub.InstallationToken(ctx, payload.InstallationID)
	if err != nil {
		return fmt.Errorf("get installation token: %w", err)
	}
	commitSHA := payload.CommitSHA
	if commitSHA == "" {
		ref := payload.Ref
		if ref == "" {
			ref = "HEAD"
		}
		commitSHA, err = w.opts.GitHub.CommitSHA(ctx, payload.Owner, payload.Repo, ref, token)
		if err != nil {
			return fmt.Errorf("resolve repository revision: %w", err)
		}
	}

	scanKind := "repository"
	inDepth := payload.Mode == "in_depth"
	if inDepth {
		scanKind = "in_depth"
	}
	scanRunID, err := w.st.CreateScanRun(ctx, payload.OrganizationID, payload.RepositoryID, scanKind, "", commitSHA)
	if err != nil {
		return err
	}
	scanStatus := "succeeded"
	scanOutcome := "clean"
	var scanErr string
	scanCoverage := map[string]any{}
	defer func() {
		if retErr != nil {
			scanStatus = "failed"
			scanOutcome = "error"
			if scanErr == "" {
				scanErr = retErr.Error()
			}
		}
		if updateErr := w.st.UpdateScanRun(context.WithoutCancel(ctx), scanRunID, scanStatus, scanOutcome, marshalScanCoverage(scanCoverage), scanErr); updateErr != nil {
			log.Error("update repository scan run failed", "error", updateErr)
		}
	}()

	workspace := filepath.Join(w.opts.WorkspaceDir, job.ID)
	defer os.RemoveAll(workspace)
	if err := os.MkdirAll(workspace, 0o750); err != nil {
		return fmt.Errorf("create workspace: %w", err)
	}
	tarball, err := os.CreateTemp("", "purplepanther-repo-*.tar.gz")
	if err != nil {
		return fmt.Errorf("create tarball temp file: %w", err)
	}
	tarballPath := tarball.Name()
	defer os.Remove(tarballPath)
	if err := w.opts.GitHub.DownloadTarball(ctx, payload.Owner, payload.Repo, commitSHA, token, tarball); err != nil {
		tarball.Close()
		return fmt.Errorf("download repository tarball: %w", err)
	}
	if err := tarball.Close(); err != nil {
		return fmt.Errorf("close tarball: %w", err)
	}
	archive, err := os.Open(tarballPath)
	if err != nil {
		return fmt.Errorf("open tarball: %w", err)
	}
	extractErr := fetch.ExtractTarGz(archive, workspace, fetch.DefaultLimits)
	archive.Close()
	if extractErr != nil {
		return fmt.Errorf("extract repository tarball: %w", extractErr)
	}
	w.profileRepository(ctx, log, payload.OrganizationID, payload.RepositoryID, scanRunID, commitSHA, workspace)
	w.graphRepository(ctx, log, payload.OrganizationID, payload.RepositoryID, scanRunID, commitSHA, workspace)

	secretResult, secretErr := w.opts.Secrets.Scan(ctx, scanner.Request{RepoPath: workspace, HMACKey: w.cfg.SecretHMACKey})
	if secretErr != nil {
		return fmt.Errorf("secrets scan: %w", secretErr)
	}
	w.recordSecretsScanCoverage(scanCoverage, secretResult)
	secretCount := 0
	seenSecretFingerprints := map[string]bool{}
	for _, finding := range secretResult.Findings {
		if finding.Fingerprint != "" {
			seenSecretFingerprints[finding.Fingerprint] = true
		}
		evidence, _ := json.Marshal(finding.Evidence)
		if _, err := w.st.UpsertFinding(ctx, payload.OrganizationID, payload.RepositoryID, scanRunID, commitSHA, store.FindingRecord{
			Engine:      "betterleaks",
			Fingerprint: finding.Fingerprint,
			Title:       finding.Title,
			Description: finding.Message,
			Severity:    finding.Severity,
			Confidence:  finding.Confidence,
			Path:        finding.Path,
			StartLine:   finding.StartLine,
			EndLine:     finding.EndLine,
			Evidence:    evidence,
		}); err != nil {
			return fmt.Errorf("store secret finding: %w", err)
		}
		secretCount++
	}
	coverageComplete := secretResult.Outcome == scanner.OutcomeSuccess
	historyCount, historyComplete := w.scanRepositoryHistory(ctx, log, payload, commitSHA, token, scanRunID, seenSecretFingerprints, scanCoverage)
	secretCount += historyCount
	if historyCount > 0 {
		scanOutcome = "findings"
	}
	if !historyComplete {
		coverageComplete = false
	}
	if !coverageComplete {
		scanOutcome = "incomplete"
	}

	supply, supplyErr := w.runSupplyChain(ctx, log, payload.OrganizationID, payload.RepositoryID, scanRunID, commitSHA, workspace)
	w.recordSupplyScanCoverage(scanCoverage, supply, supplyErr)
	aiFindingCount := 0
	if supplyErr != nil {
		log.Error("repository supply chain analysis failed", "error", supplyErr)
		scanOutcome = "incomplete"
		coverageComplete = false
	} else {
		if supply.Advisories+supply.LicenseFindings > 0 || secretCount > 0 {
			scanOutcome = "findings"
		}
		if !supply.CoverageComplete {
			log.Warn("repository supply chain coverage incomplete", "limitations", supply.Limitations)
			scanOutcome = "incomplete"
			coverageComplete = false
		}
	}

	if aiRuntime := w.aiRuntime(ctx, payload.OrganizationID); aiRuntime != nil {
		guidance, guidanceErr := w.st.EffectiveReviewGuidance(ctx, payload.OrganizationID, payload.RepositoryID)
		if guidanceErr != nil {
			log.Warn("load repository review guidance failed", "error", guidanceErr)
		}
		skill := "sast-discovery+verification"
		promptVersion := "v2"
		analyzer := aiRuntime.Analyzer
		request := aisast.Request{
			RepoRoot:           workspace,
			Revision:           commitSHA,
			ReviewFocus:        guidance.ReviewFocus,
			ReviewInstructions: guidance.ReviewInstructions,
			IgnoreInstructions: guidance.IgnoreInstructions,
			IgnoredPaths:       guidance.IgnoredPaths,
		}
		if inDepth {
			skill = "sast-in-depth"
			promptVersion = "v2-in-depth"
			cloned := *analyzer
			cloned.MaxFiles = 80
			cloned.MaxSteps = 24
			cloned.MaxTotalBytes = 720 * 1024
			cloned.MaxFileBytes = 256 * 1024
			analyzer = &cloned
			request.MaxFiles = 80
			request.MaxFileBytes = 256 * 1024
			request.MaxTotalBytes = 720 * 1024
		}
		aiRunID, runErr := w.st.CreateAIRun(ctx, scanRunID, aiRuntime.Provider, aiRuntime.Model, skill, promptVersion, "")
		if runErr != nil {
			log.Error("create repository AI run failed", "error", runErr)
		}
		aiResult, aiErr := analyzer.Analyze(ctx, request)
		if aiRunID != "" {
			status := "succeeded"
			message := ""
			if aiErr != nil {
				status = "failed"
				message = aiErr.Error()
			}
			_ = w.st.FinishAIRun(ctx, aiRunID, status, message, aiResult.InputTokens, aiResult.OutputTokens, w.aiCost(aiResult.InputTokens, aiResult.OutputTokens))
		}
		if aiErr != nil {
			log.Warn("repository AI analysis unavailable", "error", aiErr)
		} else {
			for _, finding := range aiResult.Findings {
				evidence, _ := json.Marshal(map[string]any{
					"evidence_digest": digest(finding.Evidence),
					"exploitability":  finding.Exploitability,
					"remediation":     finding.Remediation,
					"limitations":     aiResult.Limitations,
				})
				if _, err := w.st.UpsertFinding(ctx, payload.OrganizationID, payload.RepositoryID, scanRunID, commitSHA, store.FindingRecord{
					Engine:      "ai_sast",
					Fingerprint: aiFingerprint(finding),
					Title:       finding.Title,
					Description: finding.Description,
					Severity:    finding.Severity,
					Confidence:  finding.Confidence,
					CWE:         finding.CWE,
					Path:        finding.Path,
					StartLine:   finding.StartLine,
					EndLine:     finding.EndLine,
					Evidence:    evidence,
				}); err != nil {
					log.Error("store repository AI finding failed", "error", err)
					continue
				}
				aiFindingCount++
				scanOutcome = "findings"
			}
		}
	}
	resolvedCount := 0
	if coverageComplete {
		if count, err := w.st.ReconcileFindings(ctx, payload.RepositoryID, scanRunID, []string{"betterleaks", "sca", "license"}); err != nil {
			log.Error("reconcile repository findings failed", "error", err)
		} else {
			resolvedCount = int(count)
			if count > 0 {
				log.Info("marked unobserved deterministic findings remediated", "count", count)
			}
		}
	}
	w.recordScanAttribution(ctx, log, scanCoverage, scanRunID, resolvedCount, 0, "full")

	findingCount := secretCount + supply.Advisories + supply.LicenseFindings + aiFindingCount
	log.Info("repository scan complete",
		"repository", payload.Owner+"/"+payload.Repo,
		"revision", commitSHA,
		"secrets", secretCount,
		"advisories", supply.Advisories,
		"licenses", supply.LicenseFindings,
		"ai", aiFindingCount,
		"coverage_complete", coverageComplete,
	)
	w.sendNotification(ctx, log, notify.Event{
		Type:       "repository_scan",
		Repository: payload.Owner + "/" + payload.Repo,
		Revision:   commitSHA,
		ScanRunID:  scanRunID,
		URL:        strings.TrimRight(w.opts.PublicURL, "/") + "/#findings",
		Findings:   findingCount,
		Summary:    fmt.Sprintf("Repository scan: %d secret, %d dependency, %d license, %d AI findings.", secretCount, supply.Advisories, supply.LicenseFindings, aiFindingCount),
	})
	return nil
}

func (w *worker) enqueueCheckUpdate(ctx context.Context, payload jobs.ScanPullRequest, checkID int64, conclusion, title, summary string, annotations []github.Annotation) error {
	if len(annotations) > 50 {
		annotations = annotations[:50]
	}
	request := github.CheckRunRequest{
		Conclusion:  conclusion,
		CompletedAt: time.Now().UTC().Format(time.RFC3339),
		Output: &github.CheckOutput{
			Title:       title,
			Summary:     summary,
			Annotations: annotations,
		},
	}
	_, err := w.st.EnqueueOutbox(ctx, payload.OrganizationID, "github.check_run", checkRunOutboxPayload{
		InstallationID: payload.InstallationID,
		Owner:          payload.Owner,
		Repo:           payload.Repo,
		CheckID:        checkID,
		Request:        request,
	})
	if err != nil {
		return fmt.Errorf("enqueue check update: %w", err)
	}
	return nil
}

func (w *worker) finishCheck(ctx context.Context, log *slog.Logger, payload jobs.ScanPullRequest, token string, checkID int64, conclusion, title, summary string, annotations []github.Annotation) error {
	_ = token
	if err := w.enqueueCheckUpdate(ctx, payload, checkID, conclusion, title, summary, annotations); err != nil {
		log.Error("enqueue security check update failed", "error", err)
		return err
	}
	return nil
}

func (w *worker) finishAICheck(ctx context.Context, log *slog.Logger, payload jobs.ScanPullRequest, token string, checkID int64, conclusion, title, summary string, annotations []github.Annotation) error {
	_ = token
	if err := w.enqueueCheckUpdate(ctx, payload, checkID, conclusion, title, summary, annotations); err != nil {
		log.Error("enqueue AI check update failed", "error", err)
		return err
	}
	return nil
}

func annotations(findings []scanner.Finding) []github.Annotation {
	out := make([]github.Annotation, 0, len(findings))
	for _, finding := range findings {
		if finding.Path == "" || finding.StartLine <= 0 {
			continue
		}
		title := finding.Title
		if title == "" {
			title = finding.RuleID
		}
		out = append(out, github.Annotation{
			Path:            finding.Path,
			StartLine:       finding.StartLine,
			EndLine:         max(finding.StartLine, finding.EndLine),
			AnnotationLevel: "warning",
			Message:         title,
			Title:           "PurplePanther Security",
		})
	}
	return out
}

func aiAnnotations(findings []aisast.Finding) []github.Annotation {
	out := make([]github.Annotation, 0, len(findings))
	for _, finding := range findings {
		if finding.Path == "" || finding.StartLine <= 0 {
			continue
		}
		out = append(out, github.Annotation{
			Path:            finding.Path,
			StartLine:       finding.StartLine,
			EndLine:         max(finding.StartLine, finding.EndLine),
			AnnotationLevel: "warning",
			Message:         finding.Title,
			Title:           "PurplePanther AI SAST",
		})
	}
	return out
}

func aiFingerprint(finding aisast.Finding) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%d|%s", finding.Path, finding.CWE, finding.StartLine, finding.Title)))
	return "ai_sast:" + hex.EncodeToString(sum[:16])
}

func digest(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

func higherSeverity(current, candidate string) string {
	if severityRank(candidate) > severityRank(current) {
		return candidate
	}
	return current
}

func severityRank(value string) int {
	switch value {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}

// resolveBlockingPolicy merges deployment, organization, and per-repository
// blocking settings. The organization policy applies by default; an enabled
// repository override replaces its threshold. AI SAST blocking is opt-in via
// the organization policy and uses the effective threshold.
func resolveBlockingPolicy(deploymentEnforce bool, policy store.BlockingPolicy, repo store.RepositorySettings) (bool, string, bool) {
	orgThreshold := strings.ToLower(strings.TrimSpace(policy.BlockSeverity))
	orgActive := orgThreshold == "critical" || orgThreshold == "high" || orgThreshold == "medium" || orgThreshold == "low"
	enforce := deploymentEnforce
	threshold := "high"
	if orgActive {
		enforce = true
		threshold = orgThreshold
	}
	if repo.Enforcement {
		enforce = true
		if repoThreshold := strings.ToLower(strings.TrimSpace(repo.SeverityThreshold)); repoThreshold != "" {
			threshold = repoThreshold
		}
	} else if !orgActive {
		if repoThreshold := strings.ToLower(strings.TrimSpace(repo.SeverityThreshold)); repoThreshold != "" {
			threshold = repoThreshold
		}
	}
	switch threshold {
	case "critical", "high", "medium", "low":
	default:
		threshold = "high"
	}
	return enforce, threshold, policy.BlockAiSast && enforce
}

// aiCheckOutcome applies the separate AI SAST check conclusion. Without the
// explicit blocking opt-in, AI SAST remains advisory regardless of severities.
func aiCheckOutcome(findingCount int, maxSeverity, threshold string, blocking bool) (string, string) {
	if findingCount == 0 {
		if blocking {
			return "success", fmt.Sprintf("No AI SAST findings on this revision. Blocking policy active at %s severity or above.", threshold)
		}
		return "success", "No AI SAST findings on this revision."
	}
	if !blocking {
		return "neutral", fmt.Sprintf("%d AI SAST findings on this revision. Advisory mode; verify evidence before action.", findingCount)
	}
	if severityRank(maxSeverity) >= severityRank(threshold) {
		return "failure", fmt.Sprintf("%d AI SAST findings at or above %s severity on this revision. Blocking policy active; require this check in GitHub branch protection or a ruleset to block merges.", findingCount, threshold)
	}
	return "success", fmt.Sprintf("%d AI SAST findings on this revision; below the blocking threshold (%s).", findingCount, threshold)
}

// securityCheckConclusion applies the deterministic enforcement decision. A
// successful required check requires complete coverage and no finding at or
// above the configured severity threshold.
func securityCheckConclusion(conclusion string, coverageComplete bool, maxSeverity, threshold string, secretOutcome scanner.Outcome) string {
	if !coverageComplete {
		return "failure"
	}
	if conclusion == "neutral" {
		if severityRank(maxSeverity) >= severityRank(threshold) {
			return "failure"
		}
		conclusion = "success"
	}
	if secretOutcome != scanner.OutcomeSuccess {
		return "failure"
	}
	return conclusion
}

func (w *worker) sendNotification(ctx context.Context, log *slog.Logger, event notify.Event) {
	if w.opts.Notifier == nil || !w.opts.Notifier.Configured() {
		return
	}
	if err := w.opts.Notifier.Send(ctx, event); err != nil {
		log.Warn("notification delivery failed", "error", err)
	}
}

type aiRuntime struct {
	Analyzer *aisast.Analyzer
	Provider string
	Model    string
}

func (w *worker) aiRuntime(ctx context.Context, organizationID string) *aiRuntime {
	if w.st != nil && organizationID != "" {
		settings, err := w.st.GetModelSettings(ctx, organizationID)
		if err != nil {
			w.log.Warn("load model settings failed", "error", err)
		} else if settings.Enabled && settings.BaseURL != "" && settings.Model != "" {
			providerID := aisast.NormalizeProvider(settings.Provider)
			key := ""
			if settings.APIKeyCiphertext != "" {
				if w.opts.SecretBox == nil {
					w.log.Error("model API key is configured but no encryption box is available")
					return nil
				}
				key, err = w.opts.SecretBox.Decrypt(settings.APIKeyCiphertext)
				if err != nil {
					w.log.Error("decrypt model API key failed", "error", err)
					return nil
				}
			}
			provider, err := aisast.NewProvider(providerID, settings.BaseURL, key, settings.Model, w.cfg.AITimeout)
			if err != nil {
				w.log.Error("create model provider failed", "error", err, "provider", providerID)
				return nil
			}
			analyzer := aisast.NewAnalyzer(provider, aisast.ProviderConfig{Name: providerID, Model: settings.Model})
			analyzer.Tools = true
			analyzer.Verify = true
			return &aiRuntime{Analyzer: analyzer, Provider: providerID, Model: settings.Model}
		}
	}
	if w.opts.AI != nil {
		providerID := aisast.NormalizeProvider(w.cfg.AIProvider)
		return &aiRuntime{Analyzer: w.opts.AI, Provider: providerID, Model: w.cfg.AIModel}
	}
	return nil
}

func (w *worker) aiCost(inputTokens, outputTokens int) float64 {
	return float64(inputTokens)/1_000_000*w.cfg.AICostInputPer1M + float64(outputTokens)/1_000_000*w.cfg.AICostOutputPer1M
}

func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}
