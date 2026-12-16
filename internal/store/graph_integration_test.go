package store

import (
	"context"
	"encoding/json"
	"os"
	"testing"
	"time"
)

func TestAdvisoryGenerationIntegration(t *testing.T) {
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
	source := "integration-osv-test"
	defer st.pool.Exec(context.Background(), `DELETE FROM advisories WHERE source = $1`, source)
	records := []AdvisoryRecord{
		{ID: source + "-A", Summary: "A", ModifiedAt: "2026-01-01T00:00:00Z", RawDigest: "a"},
		{ID: source + "-B", Summary: "B", ModifiedAt: "2026-01-01T00:00:00Z", RawDigest: "b"},
	}
	upserted, withdrawn, err := st.ApplyAdvisoryGeneration(ctx, source, records)
	if err != nil || upserted != 2 || withdrawn != 0 {
		t.Fatalf("first generation: upserted=%d withdrawn=%d err=%v", upserted, withdrawn, err)
	}
	upserted, withdrawn, err = st.ApplyAdvisoryGeneration(ctx, source, records[:1])
	if err != nil || upserted != 1 || withdrawn != 1 {
		t.Fatalf("second generation: upserted=%d withdrawn=%d err=%v", upserted, withdrawn, err)
	}
	var withdrawnB bool
	if err := st.pool.QueryRow(ctx, `SELECT withdrawn_at IS NOT NULL FROM advisories WHERE id = $1`, source+"-B").Scan(&withdrawnB); err != nil {
		t.Fatal(err)
	}
	if !withdrawnB {
		t.Fatal("missing advisory was not marked withdrawn")
	}
}

func TestOutboxIntegration(t *testing.T) {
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
	id, err := st.EnqueueOutbox(ctx, orgID, "test.topic", map[string]string{"key": "value"})
	if err != nil {
		t.Fatal(err)
	}
	defer st.pool.Exec(context.Background(), `DELETE FROM outbox WHERE id = $1`, id)
	msgs, err := st.ClaimOutbox(ctx, 50, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	var claimed *OutboxMessage
	for i := range msgs {
		if msgs[i].ID == id {
			claimed = &msgs[i]
			break
		}
	}
	if claimed == nil {
		t.Fatal("enqueued outbox message was not claimed")
	}
	if claimed.Attempts != 1 || claimed.Status != "processing" {
		t.Fatalf("unexpected claimed message: %+v", claimed)
	}
	if err := st.FailOutbox(ctx, id, claimed.Attempts, "temporary error"); err != nil {
		t.Fatal(err)
	}
	failed, err := st.GetOutbox(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if failed.Status != "pending" || !failed.AvailableAt.After(time.Now()) {
		t.Fatalf("expected pending retry with future backoff, got %+v", failed)
	}
	// Simulate the retry backoff elapsed, then verify the stale attempt fence.
	if _, err := st.pool.Exec(ctx, `UPDATE outbox SET available_at = now() WHERE id = $1`, id); err != nil {
		t.Fatal(err)
	}
	msgs, err = st.ClaimOutbox(ctx, 50, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	for i := range msgs {
		if msgs[i].ID == id {
			claimed = &msgs[i]
		}
	}
	if claimed == nil || claimed.Attempts != 2 {
		t.Fatalf("expected second claim attempt, got %+v", claimed)
	}
	if err := st.CompleteOutbox(ctx, id, 1); err == nil {
		t.Fatal("expected stale attempt completion to be rejected")
	}
	if err := st.CompleteOutbox(ctx, id, claimed.Attempts); err != nil {
		t.Fatal(err)
	}
	final, err := st.GetOutbox(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if final.Status != "succeeded" || final.ProcessedAt == nil {
		t.Fatalf("unexpected final outbox state: %+v", final)
	}

	// A permanently failing message is dead-lettered after max attempts.
	deadID, err := st.EnqueueOutbox(ctx, orgID, "test.dead", map[string]string{"key": "dead"})
	if err != nil {
		t.Fatal(err)
	}
	defer st.pool.Exec(context.Background(), `DELETE FROM outbox WHERE id = $1`, deadID)
	if _, err := st.pool.Exec(ctx, `UPDATE outbox SET available_at = now() WHERE id = $1`, deadID); err != nil {
		t.Fatal(err)
	}
	for attempt := 1; attempt <= outboxMaxAttempts; attempt++ {
		if _, err := st.pool.Exec(ctx, `UPDATE outbox SET status = 'pending', available_at = now() WHERE id = $1`, deadID); err != nil {
			t.Fatal(err)
		}
		msgs, err := st.ClaimOutbox(ctx, 50, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		var msg *OutboxMessage
		for i := range msgs {
			if msgs[i].ID == deadID {
				msg = &msgs[i]
				break
			}
		}
		if msg == nil {
			t.Fatalf("attempt %d: dead-letter test message not claimed", attempt)
		}
		if err := st.FailOutbox(ctx, deadID, msg.Attempts, "permanent error"); err != nil {
			t.Fatal(err)
		}
	}
	deadMessage, err := st.GetOutbox(ctx, deadID)
	if err != nil {
		t.Fatal(err)
	}
	if deadMessage.Status != "dead" || deadMessage.Attempts != outboxMaxAttempts {
		t.Fatalf("expected dead-lettered outbox message, got %+v", deadMessage)
	}
	if err := st.RetryOutboxMessage(ctx, deadID); err != nil {
		t.Fatal(err)
	}
	requeued, err := st.GetOutbox(ctx, deadID)
	if err != nil {
		t.Fatal(err)
	}
	if requeued.Status != "pending" || requeued.Attempts != 0 || requeued.LastError != "" {
		t.Fatalf("expected requeued outbox message, got %+v", requeued)
	}
}

// TestGraphStoreIntegration runs only when PURPLEPANTHER_TEST_DATABASE_URL is
// set (the CI integration job provides a disposable PostgreSQL service).
func TestGraphStoreIntegration(t *testing.T) {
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
	instID, err := st.UpsertInstallation(ctx, orgID, 900000001, "integration-test", "Organization")
	if err != nil {
		t.Fatal(err)
	}
	repoID, err := st.UpsertRepository(ctx, orgID, instID, 900000002, "integration", "graph-test", "integration/graph-test", "main", false, false)
	if err != nil {
		t.Fatal(err)
	}
	defer st.pool.Exec(context.Background(), `DELETE FROM repositories WHERE id = $1`, repoID)

	graph := []byte(`{"schema_version":1,"extractor_version":2,"stats":{"nodes":2,"edges":1,"subsystems":1},"nodes":[],"edges":[]}`)
	if err := st.SaveRepositoryGraph(ctx, orgID, repoID, "", "rev1", graph); err != nil {
		t.Fatal(err)
	}
	latest, err := st.LatestRepositoryGraph(ctx, repoID)
	if err != nil {
		t.Fatal(err)
	}
	var snapshot map[string]any
	if err := json.Unmarshal(latest.Graph, &snapshot); err != nil {
		t.Fatal(err)
	}
	if snapshot["extractor_version"].(float64) != 2 || latest.Revision != "rev1" {
		t.Fatalf("unexpected latest graph: %+v", latest)
	}

	// A repository with an outdated extractor version is queued for rebuild.
	outdatedRepo, err := st.UpsertRepository(ctx, orgID, instID, 900000003, "integration", "graph-old", "integration/graph-old", "main", false, false)
	if err != nil {
		t.Fatal(err)
	}
	defer st.pool.Exec(context.Background(), `DELETE FROM repositories WHERE id = $1`, outdatedRepo)
	if err := st.SaveRepositoryGraph(ctx, orgID, outdatedRepo, "", "old", []byte(`{"schema_version":1,"extractor_version":1,"stats":{"nodes":0,"edges":0,"subsystems":0},"nodes":[],"edges":[]}`)); err != nil {
		t.Fatal(err)
	}
	targets, err := st.ListRepositoriesWithoutGraph(ctx, 100, 2)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, target := range targets {
		if target.ID == outdatedRepo {
			found = true
		}
		if target.ID == repoID {
			t.Fatalf("up-to-date repo %s should not be listed", repoID)
		}
	}
	if !found {
		t.Fatal("outdated extractor snapshot was not scheduled for rebuild")
	}

	// Findings overlay query returns active findings only.
	if _, err := st.pool.Exec(ctx, `
		INSERT INTO findings (organization_id, repository_id, engine, fingerprint, title, severity, status)
		VALUES ($1, $2, 'test', 'fp-open', 'Open issue', 'high', 'open'),
		       ($1, $2, 'test', 'fp-fixed', 'Fixed issue', 'critical', 'remediated')
	`, orgID, repoID); err != nil {
		t.Fatal(err)
	}
	findings, err := st.ListRepositoryGraphFindings(ctx, repoID)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 || findings[0].Title != "Open issue" || findings[0].Severity != "high" {
		t.Fatalf("unexpected graph findings: %+v", findings)
	}

	// Retention keeps the latest snapshot but prunes superseded old ones.
	if err := st.SaveRepositoryGraph(ctx, orgID, repoID, "", "rev2", graph); err != nil {
		t.Fatal(err)
	}
	if _, err := st.pool.Exec(ctx, `
		UPDATE repository_graphs SET created_at = now() - interval '120 days'
		WHERE repository_id = $1 AND revision = 'rev1'
	`, repoID); err != nil {
		t.Fatal(err)
	}
	stats, err := st.RunRetention(ctx, 30, 30)
	if err != nil {
		t.Fatal(err)
	}
	if stats.RepositoryGraphs < 1 {
		t.Fatalf("expected superseded graph to be pruned, stats=%+v", stats)
	}
	remaining, err := st.LatestRepositoryGraph(ctx, repoID)
	if err != nil || remaining.Revision != "rev2" {
		t.Fatalf("latest graph should survive retention: %+v err=%v", remaining, err)
	}
}
