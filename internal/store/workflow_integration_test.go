package store

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/purplepanther/purplepanther/internal/verify"
)

func TestWorkflowExtensionsIntegration(t *testing.T) {
	dsn := os.Getenv("PURPLEPANTHER_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("PURPLEPANTHER_TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	st, err := Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	orgID, err := st.DefaultOrganizationID(ctx)
	if err != nil {
		t.Fatal(err)
	}
	installationID, err := st.UpsertInstallation(ctx, orgID, time.Now().UnixNano(), "integration-org", "Organization")
	if err != nil {
		t.Fatal(err)
	}
	repoID, err := st.UpsertRepository(ctx, orgID, installationID, time.Now().UnixNano()+1, "integration-org", "repo", "integration-org/repo-lifecycle", "main", false, false)
	if err != nil {
		t.Fatal(err)
	}
	defer st.pool.Exec(context.Background(), `DELETE FROM repositories WHERE id = $1`, repoID)
	scanRunID, err := st.CreateScanRun(ctx, orgID, repoID, "demo", "base", "head")
	if err != nil {
		t.Fatal(err)
	}
	findingID, err := st.UpsertFinding(ctx, orgID, repoID, scanRunID, "head", FindingRecord{
		Engine: "sca", Fingerprint: "sca:integration", Title: "Integration finding", Severity: "high", Path: "package-lock.json", StartLine: 1, EndLine: 1,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Standalone PR verification run (nullable remediation_id + scan_run_id).
	prRun, err := st.SavePRVerificationRun(ctx, orgID, repoID, scanRunID, "base", "head", "passed", "ok", verify.Result{Status: "passed"})
	if err != nil {
		t.Fatal(err)
	}
	if prRun.ScanRunID != scanRunID || prRun.RemediationID != "" || prRun.Trigger != "pull_request" {
		t.Fatalf("unexpected standalone verification run: %+v", prRun)
	}
	runs, err := st.ListVerificationRuns(ctx, repoID, scanRunID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(runs) != 1 || runs[0].ID != prRun.ID {
		t.Fatalf("unexpected verification runs: %+v", runs)
	}

	// Fork metadata persists across remediation offer updates and reads.
	offer, err := st.UpsertRemediationOffer(ctx, RemediationOfferInput{
		OrganizationID: orgID, RepositoryID: repoID, ScanRunID: scanRunID, PullRequestNumber: 7,
		HeadRevision: "head", BaseRevision: "base", HeadRef: "feature", BaseRef: "main",
		HeadRepoOwner: "contributor", HeadRepoName: "repo", HeadRepoFullName: "contributor/repo",
		Summary: "offer", Items: []RemediationItem{{FindingID: findingID, Engine: "sca", Title: "Integration finding", Severity: "high", Path: "package-lock.json", StartLine: 1, Status: "pending"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if offer.HeadRepoFullName != "contributor/repo" || offer.HeadRepoOwner != "contributor" || offer.HeadRepoName != "repo" {
		t.Fatalf("fork metadata missing from remediation offer: %+v", offer)
	}
	if _, err := st.SaveVerificationRun(ctx, orgID, repoID, offer.ID, "passed", "remediation ok", verify.Result{Status: "passed"}); err != nil {
		t.Fatal(err)
	}
	got, err := st.GetRemediation(ctx, offer.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.HeadRepoFullName != "contributor/repo" || len(got.Items) != 1 || got.Verification == nil || got.Verification.Status != "passed" {
		t.Fatalf("unexpected remediation detail: %+v", got)
	}
	list, total, err := st.ListRemediations(ctx, 10, 0, nil, repoID)
	if err != nil {
		t.Fatal(err)
	}
	if total != 1 || len(list) != 1 || list[0].HeadRepoFullName != "contributor/repo" {
		t.Fatalf("unexpected remediation list: total=%d list=%+v", total, list)
	}

	// Pull request review columns and scan order must stay aligned.
	if err := st.UpsertPullRequestReview(ctx, PullRequestReviewRecord{
		OrganizationID: orgID, RepositoryID: repoID, Number: 7, Title: "Fork PR", HTMLURL: "https://example.invalid/pr/7",
		Author: "contributor", HeadRef: "feature", BaseRef: "main", HeadRepoFullName: "contributor/repo", HeadRevision: "head",
		State: "open", CommentID: 42, CommentURL: "https://example.invalid/comment/42", ScanRunID: scanRunID,
		RemediationID: offer.ID, FindingsCount: 1, HighCount: 1, HighestSeverity: "high", Actionable: true,
	}); err != nil {
		t.Fatal(err)
	}
	reviews, total, err := st.ListPullRequestReviews(ctx, 10, 0, "all", nil, repoID)
	if err != nil {
		t.Fatal(err)
	}
	if total != 1 || len(reviews) != 1 {
		t.Fatalf("unexpected pull request reviews: total=%d reviews=%+v", total, reviews)
	}
	review := reviews[0]
	if review.Number != 7 || review.Author != "contributor" || review.HeadRef != "feature" || review.BaseRef != "main" || review.HeadRepoFullName != "contributor/repo" || review.HeadRevision != "head" {
		t.Fatalf("pull request review fields misaligned: %+v", review)
	}
	if review.RemediationID != offer.ID || review.FindingsCount != 1 || review.HighCount != 1 || review.CommentID != 42 {
		t.Fatalf("pull request review summary fields missing: %+v", review)
	}
}
