package github

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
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

func testAppClient(t *testing.T, server *httptest.Server) *Client {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	client := testClient(server)
	client.AppID = 42
	client.key = key
	return client
}

func TestListInstallations(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/app/installations" {
			t.Errorf("unexpected path: %s", r.URL.Path)
		}
		if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
			t.Errorf("missing app JWT")
		}
		_ = json.NewEncoder(w).Encode([]map[string]any{
			{"id": 99, "account": map[string]string{"login": "acme", "type": "Organization"}},
		})
	}))
	defer server.Close()

	installations, err := testAppClient(t, server).ListInstallations(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(installations) != 1 || installations[0].ID != 99 || installations[0].Account.Login != "acme" {
		t.Fatalf("unexpected installations: %+v", installations)
	}
}

func TestListInstallationRepositories(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/app/installations/99/access_tokens":
			_ = json.NewEncoder(w).Encode(map[string]any{"token": "install-token", "expires_at": "2026-12-14T00:00:00Z"})
		case r.Method == http.MethodGet && r.URL.Path == "/installation/repositories":
			if r.Header.Get("Authorization") != "Bearer install-token" {
				t.Errorf("unexpected token: %q", r.Header.Get("Authorization"))
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"total_count": 1,
				"repositories": []map[string]any{{
					"id": 7, "name": "repo", "full_name": "acme/repo", "default_branch": "main",
					"owner": map[string]string{"login": "acme"},
				}},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	repos, err := testAppClient(t, server).ListInstallationRepositories(context.Background(), 99)
	if err != nil {
		t.Fatal(err)
	}
	if len(repos) != 1 || repos[0].FullName != "acme/repo" || repos[0].Owner.Login != "acme" {
		t.Fatalf("unexpected repositories: %+v", repos)
	}
}

func TestCloneURL(t *testing.T) {
	cases := []struct {
		base, want string
	}{
		{"https://api.github.com", "https://github.com/acme/repo.git"},
		{"https://api.github.com/", "https://github.com/acme/repo.git"},
		{"https://ghe.example.com/api/v3", "https://ghe.example.com/acme/repo.git"},
		{"https://ghe.example.com/api/v3/", "https://ghe.example.com/acme/repo.git"},
		{"", "https://github.com/acme/repo.git"},
	}
	for _, tc := range cases {
		client := &Client{BaseURL: tc.base}
		if got := client.CloneURL("acme", "repo"); got != tc.want {
			t.Errorf("CloneURL with base %q = %q, want %q", tc.base, got, tc.want)
		}
	}
}

func TestCommitSHA(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/repos/o/r/commits/main" {
			t.Errorf("unexpected path: %s", r.URL.Path)
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"sha": "abc123"})
	}))
	defer server.Close()

	sha, err := testClient(server).CommitSHA(context.Background(), "o", "r", "main", "token")
	if err != nil {
		t.Fatal(err)
	}
	if sha != "abc123" {
		t.Fatalf("unexpected sha: %q", sha)
	}
}

func TestUpdateCheckRunOmitsName(t *testing.T) {
	var body map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPatch {
			t.Errorf("unexpected method: %s", r.Method)
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{}`))
	}))
	defer server.Close()

	if err := testClient(server).UpdateCheckRun(context.Background(), "o", "r", 7, "token", CheckRunRequest{
		Conclusion: "neutral",
		Output:     &CheckOutput{Title: "PurplePanther Security", Summary: "done"},
	}); err != nil {
		t.Fatal(err)
	}
	if _, ok := body["name"]; ok {
		t.Fatalf("update request must not blank the check name: %+v", body)
	}
	if _, ok := body["head_sha"]; ok {
		t.Fatalf("update request should not send an empty head_sha: %+v", body)
	}
	if body["conclusion"] != "neutral" {
		t.Fatalf("missing conclusion: %+v", body)
	}
}
