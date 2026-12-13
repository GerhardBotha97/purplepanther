package github

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func testClient(server *httptest.Server) *Client {
	return &Client{
		BaseURL:    server.URL,
		APIVersion: "2022-11-28",
		UserAgent:  "purplepanther-test",
		HTTP:       server.Client(),
	}
}

func TestEnsureCheckRunFindsExisting(t *testing.T) {
	var created bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/check-runs") {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"check_runs": []map[string]any{{"id": 42, "external_id": "run-key"}},
			})
			return
		}
		if r.Method == http.MethodPost {
			created = true
		}
		http.NotFound(w, r)
	}))
	defer server.Close()

	id, err := testClient(server).EnsureCheckRun(context.Background(), "o", "r", "token", CheckRunRequest{
		Name:       "PurplePanther Security",
		HeadSHA:    "abc",
		ExternalID: "run-key",
	})
	if err != nil {
		t.Fatal(err)
	}
	if id != 42 {
		t.Fatalf("expected 42, got %d", id)
	}
	if created {
		t.Fatal("expected existing check run to be reused")
	}
}

func TestEnsureCheckRunCreates(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			_ = json.NewEncoder(w).Encode(map[string]any{"check_runs": []any{}})
			return
		}
		if r.Method == http.MethodPost {
			var body CheckRunRequest
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Errorf("decode body: %v", err)
				return
			}
			if body.ExternalID != "run-key" || body.HeadSHA != "abc" {
				t.Errorf("unexpected body: %+v", body)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 7})
			return
		}
		http.NotFound(w, r)
	}))
	defer server.Close()

	id, err := testClient(server).EnsureCheckRun(context.Background(), "o", "r", "token", CheckRunRequest{
		Name:       "PurplePanther Security",
		HeadSHA:    "abc",
		ExternalID: "run-key",
	})
	if err != nil {
		t.Fatal(err)
	}
	if id != 7 {
		t.Fatalf("expected 7, got %d", id)
	}
}

func TestPullRequestDiff(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/repos/o/r/pulls/12" {
			t.Errorf("unexpected path: %s", r.URL.Path)
			return
		}
		if got := r.Header.Get("Authorization"); got != "Bearer token" {
			t.Errorf("unexpected auth: %q", got)
			return
		}
		if got := r.Header.Get("Accept"); got != "application/vnd.github.v3.diff" {
			t.Errorf("unexpected accept: %q", got)
			return
		}
		_, _ = w.Write([]byte("diff --git a/x b/x\n"))
	}))
	defer server.Close()

	diff, err := testClient(server).PullRequestDiff(context.Background(), "o", "r", 12, "token")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(diff, "diff --git") {
		t.Fatalf("unexpected diff: %q", diff)
	}
}
