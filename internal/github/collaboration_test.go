package github

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestUpsertIssueCommentUpdatesExistingMarker(t *testing.T) {
	var method, path, body string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/issues/12/comments") {
			_ = json.NewEncoder(w).Encode([]map[string]any{{
				"id": 55, "body": "old body <!-- purplepanther:pr-scan-comment -->", "html_url": "https://github.com/o/r/pull/12#issuecomment-55",
			}})
			return
		}
		if r.Method == http.MethodPatch && strings.HasSuffix(r.URL.Path, "/issues/comments/55") {
			method, path = r.Method, r.URL.Path
			var decoded map[string]string
			_ = json.NewDecoder(r.Body).Decode(&decoded)
			body = decoded["body"]
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": 55, "body": body, "html_url": "https://github.com/o/r/pull/12#issuecomment-55",
			})
			return
		}
		t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
		http.NotFound(w, r)
	}))
	defer server.Close()

	comment, err := testClient(server).UpsertIssueComment(context.Background(), "o", "r", 12, "token", "<!-- purplepanther:pr-scan-comment -->", "new body")
	if err != nil {
		t.Fatal(err)
	}
	if method != http.MethodPatch || path != "/repos/o/r/issues/comments/55" {
		t.Fatalf("expected update comment, got %s %s", method, path)
	}
	if body != "new body" || comment.ID != 55 {
		t.Fatalf("unexpected comment: %+v body=%q", comment, body)
	}
}

func TestUpsertIssueCommentCreatesWhenMissing(t *testing.T) {
	var created bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/issues/8/comments"):
			_ = json.NewEncoder(w).Encode([]map[string]any{{"id": 1, "body": "human comment"}})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/issues/8/comments"):
			created = true
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": 77, "body": "new", "html_url": "https://github.com/o/r/pull/8#issuecomment-77",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	comment, err := testClient(server).UpsertIssueComment(context.Background(), "o", "r", 8, "token", "marker", "new")
	if err != nil {
		t.Fatal(err)
	}
	if !created || comment.ID != 77 {
		t.Fatalf("expected created comment, created=%v comment=%+v", created, comment)
	}
}

func TestGitTreeCommitAndPullRequestCalls(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/repos/o/r/git/commits/parent":
			_ = json.NewEncoder(w).Encode(map[string]any{"tree": map[string]string{"sha": "tree-base"}})
		case r.Method == http.MethodPost && r.URL.Path == "/repos/o/r/git/trees":
			var req struct {
				BaseTree string         `json:"base_tree"`
				Tree     []GitTreeEntry `json:"tree"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Fatal(err)
			}
			if req.BaseTree != "tree-base" || len(req.Tree) != 1 || req.Tree[0].Content != "fixed" {
				t.Errorf("unexpected tree request: %+v", req)
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"sha": "tree-new"})
		case r.Method == http.MethodPost && r.URL.Path == "/repos/o/r/git/commits":
			var req map[string]any
			_ = json.NewDecoder(r.Body).Decode(&req)
			if req["tree"] != "tree-new" {
				t.Errorf("unexpected commit request: %+v", req)
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"sha": "commit-new"})
		case r.Method == http.MethodPost && r.URL.Path == "/repos/o/r/pulls":
			var req CreatePullRequestRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			if req.Head != "purplepanther/fix-abc" || req.Base != "feature" {
				t.Errorf("unexpected pull request request: %+v", req)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"number": 9, "html_url": "https://github.com/o/r/pull/9",
				"head": map[string]any{"ref": "purplepanther/fix-abc"},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/repos/o/r/git/ref/heads/main":
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"message":"Not Found"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	client := testClient(server)
	ctx := context.Background()
	treeSHA, err := client.GetCommitTreeSHA(ctx, "o", "r", "token", "parent")
	if err != nil || treeSHA != "tree-base" {
		t.Fatalf("tree: %q %v", treeSHA, err)
	}
	newTree, err := client.CreateTree(ctx, "o", "r", "token", treeSHA, []GitTreeEntry{{Path: "a.txt", Mode: "100644", Type: "blob", Content: "fixed"}})
	if err != nil || newTree != "tree-new" {
		t.Fatalf("create tree: %q %v", newTree, err)
	}
	newCommit, err := client.CreateCommit(ctx, "o", "r", "token", "msg", newTree, []string{"parent"})
	if err != nil || newCommit != "commit-new" {
		t.Fatalf("create commit: %q %v", newCommit, err)
	}
	pr, err := client.CreatePullRequest(ctx, "o", "r", "token", CreatePullRequestRequest{Title: "t", Head: "purplepanther/fix-abc", Base: "feature", Body: "b"})
	if err != nil || pr.Number != 9 || pr.HTMLURL == "" {
		t.Fatalf("create PR: %+v %v", pr, err)
	}
	if _, err := client.GetRef(ctx, "o", "r", "token", "heads/main"); !IsNotFound(err) {
		t.Fatalf("expected not found, got %v", err)
	}
}
