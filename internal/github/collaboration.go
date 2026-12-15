package github

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"strings"
	"time"
)

// PullRequestInfo is the subset of pull request metadata used by remediation.
type PullRequestInfo struct {
	Number  int    `json:"number"`
	Title   string `json:"title"`
	HTMLURL string `json:"html_url"`
	State   string `json:"state"`
	Merged  bool   `json:"merged"`
	Draft   bool   `json:"draft"`
	User    struct {
		Login string `json:"login"`
	} `json:"user"`
	Head struct {
		SHA  string      `json:"sha"`
		Ref  string      `json:"ref"`
		Repo *Repository `json:"repo"`
	} `json:"head"`
	Base struct {
		SHA  string      `json:"sha"`
		Ref  string      `json:"ref"`
		Repo *Repository `json:"repo"`
	} `json:"base"`
}

// IssueComment is one pull request conversation comment.
type IssueComment struct {
	ID        int64     `json:"id"`
	Body      string    `json:"body"`
	HTMLURL   string    `json:"html_url"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
	User      struct {
		Login string `json:"login"`
	} `json:"user"`
}

// GetPullRequest returns pull request branch metadata.
func (c *Client) GetPullRequest(ctx context.Context, owner, repo string, number int, token string) (PullRequestInfo, error) {
	path := fmt.Sprintf("/repos/%s/%s/pulls/%d", url.PathEscape(owner), url.PathEscape(repo), number)
	resp, err := c.do(ctx, "GET", path, nil, token, "")
	if err != nil {
		return PullRequestInfo{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return PullRequestInfo{}, apiError(resp)
	}
	var decoded PullRequestInfo
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&decoded); err != nil {
		return PullRequestInfo{}, fmt.Errorf("decode pull request: %w", err)
	}
	return decoded, nil
}

// ListIssueComments lists conversation comments on a pull request.
func (c *Client) ListIssueComments(ctx context.Context, owner, repo string, number int, token string) ([]IssueComment, error) {
	var all []IssueComment
	for page := 1; page <= 10; page++ {
		path := fmt.Sprintf("/repos/%s/%s/issues/%d/comments?per_page=100&page=%d",
			url.PathEscape(owner), url.PathEscape(repo), number, page)
		resp, err := c.do(ctx, "GET", path, nil, token, "")
		if err != nil {
			return nil, err
		}
		var batch []IssueComment
		decodeErr := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&batch)
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			err := apiError(resp)
			resp.Body.Close()
			return nil, err
		}
		resp.Body.Close()
		if decodeErr != nil {
			return nil, fmt.Errorf("decode issue comments: %w", decodeErr)
		}
		all = append(all, batch...)
		if len(batch) < 100 {
			break
		}
	}
	return all, nil
}

// CreateIssueComment creates a conversation comment on a pull request.
func (c *Client) CreateIssueComment(ctx context.Context, owner, repo string, number int, token, body string) (IssueComment, error) {
	path := fmt.Sprintf("/repos/%s/%s/issues/%d/comments", url.PathEscape(owner), url.PathEscape(repo), number)
	resp, err := c.doJSON(ctx, "POST", path, map[string]string{"body": body}, token)
	if err != nil {
		return IssueComment{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return IssueComment{}, apiError(resp)
	}
	var comment IssueComment
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&comment); err != nil {
		return IssueComment{}, fmt.Errorf("decode issue comment: %w", err)
	}
	return comment, nil
}

// UpdateIssueComment updates an existing conversation comment.
func (c *Client) UpdateIssueComment(ctx context.Context, owner, repo string, commentID int64, token, body string) (IssueComment, error) {
	path := fmt.Sprintf("/repos/%s/%s/issues/comments/%d", url.PathEscape(owner), url.PathEscape(repo), commentID)
	resp, err := c.doJSON(ctx, "PATCH", path, map[string]string{"body": body}, token)
	if err != nil {
		return IssueComment{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return IssueComment{}, apiError(resp)
	}
	var comment IssueComment
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&comment); err != nil {
		return IssueComment{}, fmt.Errorf("decode issue comment: %w", err)
	}
	return comment, nil
}

// UpsertIssueComment finds the comment containing marker and updates it, or
// creates a new comment when none exists.
func (c *Client) UpsertIssueComment(ctx context.Context, owner, repo string, number int, token, marker, body string) (IssueComment, error) {
	comments, err := c.ListIssueComments(ctx, owner, repo, number, token)
	if err != nil {
		return IssueComment{}, err
	}
	for _, comment := range comments {
		if marker != "" && strings.Contains(comment.Body, marker) {
			return c.UpdateIssueComment(ctx, owner, repo, comment.ID, token, body)
		}
	}
	return c.CreateIssueComment(ctx, owner, repo, number, token, body)
}

// GitTreeEntry is one change in a new Git tree.
type GitTreeEntry struct {
	Path    string `json:"path"`
	Mode    string `json:"mode"`
	Type    string `json:"type"`
	Content string `json:"content,omitempty"`
}

func escapeGitRefPath(ref string) string {
	parts := strings.Split(strings.TrimPrefix(ref, "/"), "/")
	for i := range parts {
		parts[i] = url.PathEscape(parts[i])
	}
	return strings.Join(parts, "/")
}

// GetRef resolves a Git reference such as heads/main to its SHA.
func (c *Client) GetRef(ctx context.Context, owner, repo, token, ref string) (string, error) {
	path := fmt.Sprintf("/repos/%s/%s/git/ref/%s", url.PathEscape(owner), url.PathEscape(repo), escapeGitRefPath(ref))
	resp, err := c.do(ctx, "GET", path, nil, token, "")
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", apiError(resp)
	}
	var decoded struct {
		Object struct {
			SHA string `json:"sha"`
		} `json:"object"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&decoded); err != nil {
		return "", fmt.Errorf("decode git ref: %w", err)
	}
	return decoded.Object.SHA, nil
}

// CreateRef creates a branch reference pointing at sha.
func (c *Client) CreateRef(ctx context.Context, owner, repo, token, ref, sha string) error {
	path := fmt.Sprintf("/repos/%s/%s/git/refs", url.PathEscape(owner), url.PathEscape(repo))
	resp, err := c.doJSON(ctx, "POST", path, map[string]string{"ref": ref, "sha": sha}, token)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return apiError(resp)
	}
	return nil
}

// UpdateRef moves an existing branch reference to sha.
func (c *Client) UpdateRef(ctx context.Context, owner, repo, token, ref, sha string, force bool) error {
	path := fmt.Sprintf("/repos/%s/%s/git/refs/%s", url.PathEscape(owner), url.PathEscape(repo), escapeGitRefPath(ref))
	resp, err := c.doJSON(ctx, "PATCH", path, map[string]any{"sha": sha, "force": force}, token)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return apiError(resp)
	}
	return nil
}

// GetCommitTreeSHA returns the tree SHA of a commit.
func (c *Client) GetCommitTreeSHA(ctx context.Context, owner, repo, token, commitSHA string) (string, error) {
	path := fmt.Sprintf("/repos/%s/%s/git/commits/%s", url.PathEscape(owner), url.PathEscape(repo), url.PathEscape(commitSHA))
	resp, err := c.do(ctx, "GET", path, nil, token, "")
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", apiError(resp)
	}
	var decoded struct {
		Tree struct {
			SHA string `json:"sha"`
		} `json:"tree"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&decoded); err != nil {
		return "", fmt.Errorf("decode git commit: %w", err)
	}
	if decoded.Tree.SHA == "" {
		return "", fmt.Errorf("GitHub returned an empty tree SHA")
	}
	return decoded.Tree.SHA, nil
}

// CreateTree creates a Git tree based on baseTreeSHA with inline blobs.
func (c *Client) CreateTree(ctx context.Context, owner, repo, token, baseTreeSHA string, entries []GitTreeEntry) (string, error) {
	path := fmt.Sprintf("/repos/%s/%s/git/trees", url.PathEscape(owner), url.PathEscape(repo))
	resp, err := c.doJSON(ctx, "POST", path, map[string]any{"base_tree": baseTreeSHA, "tree": entries}, token)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", apiError(resp)
	}
	var decoded struct {
		SHA string `json:"sha"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&decoded); err != nil {
		return "", fmt.Errorf("decode git tree: %w", err)
	}
	if decoded.SHA == "" {
		return "", fmt.Errorf("GitHub returned an empty tree SHA")
	}
	return decoded.SHA, nil
}

// CreateCommit creates a Git commit with the given tree and parent commit.
func (c *Client) CreateCommit(ctx context.Context, owner, repo, token, message, treeSHA string, parents []string) (string, error) {
	path := fmt.Sprintf("/repos/%s/%s/git/commits", url.PathEscape(owner), url.PathEscape(repo))
	resp, err := c.doJSON(ctx, "POST", path, map[string]any{
		"message": message,
		"tree":    treeSHA,
		"parents": parents,
	}, token)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", apiError(resp)
	}
	var decoded struct {
		SHA string `json:"sha"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&decoded); err != nil {
		return "", fmt.Errorf("decode git commit: %w", err)
	}
	if decoded.SHA == "" {
		return "", fmt.Errorf("GitHub returned an empty commit SHA")
	}
	return decoded.SHA, nil
}

// CreatePullRequestRequest is the input to CreatePullRequest.
type CreatePullRequestRequest struct {
	Title string `json:"title"`
	Head  string `json:"head"`
	Base  string `json:"base"`
	Body  string `json:"body"`
	Draft bool   `json:"draft,omitempty"`
}

// CreatePullRequest opens a pull request.
func (c *Client) CreatePullRequest(ctx context.Context, owner, repo, token string, req CreatePullRequestRequest) (PullRequestInfo, error) {
	path := fmt.Sprintf("/repos/%s/%s/pulls", url.PathEscape(owner), url.PathEscape(repo))
	resp, err := c.doJSON(ctx, "POST", path, req, token)
	if err != nil {
		return PullRequestInfo{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return PullRequestInfo{}, apiError(resp)
	}
	var pr PullRequestInfo
	if err := json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(&pr); err != nil {
		return PullRequestInfo{}, fmt.Errorf("decode pull request: %w", err)
	}
	return pr, nil
}

// FindOpenPullRequestByHead returns an open pull request for a branch in the
// same repository, if one exists.
func (c *Client) FindOpenPullRequestByHead(ctx context.Context, owner, repo, token, branch string) (PullRequestInfo, bool, error) {
	query := url.Values{}
	query.Set("state", "open")
	query.Set("head", owner+":"+branch)
	query.Set("per_page", "100")
	path := fmt.Sprintf("/repos/%s/%s/pulls?%s", url.PathEscape(owner), url.PathEscape(repo), query.Encode())
	resp, err := c.do(ctx, "GET", path, nil, token, "")
	if err != nil {
		return PullRequestInfo{}, false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return PullRequestInfo{}, false, apiError(resp)
	}
	var pulls []PullRequestInfo
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&pulls); err != nil {
		return PullRequestInfo{}, false, fmt.Errorf("decode pull requests: %w", err)
	}
	want := strings.ToLower(owner + "/" + repo)
	for _, pr := range pulls {
		if pr.Head.Ref != branch {
			continue
		}
		if pr.Head.Repo != nil && pr.Head.Repo.FullName != "" && strings.ToLower(pr.Head.Repo.FullName) != want {
			continue
		}
		return pr, true, nil
	}
	return PullRequestInfo{}, false, nil
}
