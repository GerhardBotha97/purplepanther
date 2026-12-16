package github

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const defaultAPI = "https://api.github.com"

// Client is a minimal GitHub App API client.
type Client struct {
	AppID      int64
	BaseURL    string
	APIVersion string
	UserAgent  string
	HTTP       *http.Client

	key *rsa.PrivateKey
}

// New parses the App private key and creates a client.
func New(appID int64, privateKeyPEM, baseURL string) (*Client, error) {
	if appID == 0 {
		return nil, fmt.Errorf("GitHub App ID is required")
	}
	key, err := parsePrivateKey(privateKeyPEM)
	if err != nil {
		return nil, err
	}
	if baseURL == "" {
		baseURL = defaultAPI
	}
	return &Client{
		AppID:      appID,
		BaseURL:    strings.TrimRight(baseURL, "/"),
		APIVersion: "2022-11-28",
		UserAgent:  "purplepanther",
		HTTP:       &http.Client{Timeout: 60 * time.Second},
		key:        key,
	}, nil
}

// InstallationToken exchanges an App JWT for a repository-scoped installation token.
func (c *Client) InstallationToken(ctx context.Context, installationID int64) (string, time.Time, error) {
	jwt, err := c.appJWT(time.Now())
	if err != nil {
		return "", time.Time{}, err
	}
	resp, err := c.do(ctx, http.MethodPost, fmt.Sprintf("/app/installations/%d/access_tokens", installationID), nil, jwt, "")
	if err != nil {
		return "", time.Time{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", time.Time{}, apiError(resp)
	}
	var decoded struct {
		Token     string    `json:"token"`
		ExpiresAt time.Time `json:"expires_at"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&decoded); err != nil {
		return "", time.Time{}, fmt.Errorf("decode installation token: %w", err)
	}
	if decoded.Token == "" {
		return "", time.Time{}, fmt.Errorf("GitHub returned an empty installation token")
	}
	return decoded.Token, decoded.ExpiresAt, nil
}

// Installation is a GitHub App installation.
type Installation struct {
	ID          int64      `json:"id"`
	SuspendedAt *time.Time `json:"suspended_at,omitempty"`
	Account     struct {
		Login string `json:"login"`
		Type  string `json:"type"`
	} `json:"account"`
}

// ListInstallations lists every installation of the App.
func (c *Client) ListInstallations(ctx context.Context) ([]Installation, error) {
	jwt, err := c.appJWT(time.Now())
	if err != nil {
		return nil, err
	}
	var all []Installation
	for page := 1; page <= 20; page++ {
		path := fmt.Sprintf("/app/installations?per_page=100&page=%d", page)
		resp, err := c.do(ctx, http.MethodGet, path, nil, jwt, "")
		if err != nil {
			return nil, err
		}
		var batch []Installation
		decodeErr := json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(&batch)
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			err := apiError(resp)
			resp.Body.Close()
			return nil, err
		}
		resp.Body.Close()
		if decodeErr != nil {
			return nil, fmt.Errorf("decode installations: %w", decodeErr)
		}
		all = append(all, batch...)
		if len(batch) < 100 {
			break
		}
	}
	return all, nil
}

// ListInstallationRepositories lists repositories accessible to an installation.
func (c *Client) ListInstallationRepositories(ctx context.Context, installationID int64) ([]Repository, error) {
	token, _, err := c.InstallationToken(ctx, installationID)
	if err != nil {
		return nil, err
	}
	var all []Repository
	for page := 1; page <= 20; page++ {
		path := fmt.Sprintf("/installation/repositories?per_page=100&page=%d", page)
		resp, err := c.do(ctx, http.MethodGet, path, nil, token, "")
		if err != nil {
			return nil, err
		}
		var decoded struct {
			TotalCount   int          `json:"total_count"`
			Repositories []Repository `json:"repositories"`
		}
		decodeErr := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&decoded)
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			err := apiError(resp)
			resp.Body.Close()
			return nil, err
		}
		resp.Body.Close()
		if decodeErr != nil {
			return nil, fmt.Errorf("decode installation repositories: %w", decodeErr)
		}
		all = append(all, decoded.Repositories...)
		if len(decoded.Repositories) < 100 || (decoded.TotalCount > 0 && len(all) >= decoded.TotalCount) {
			break
		}
	}
	return all, nil
}

// CloneURL returns the HTTPS Git clone URL for a repository. It maps the
// GitHub API base URL to the corresponding Git host for GitHub.com and
// GitHub Enterprise Server deployments.
func (c *Client) CloneURL(owner, repo string) string {
	base := strings.TrimRight(strings.TrimSpace(c.BaseURL), "/")
	if base == "" {
		base = defaultAPI
	}
	parsed, err := url.Parse(base)
	if err == nil && parsed.Scheme != "" && parsed.Host != "" {
		path := strings.TrimRight(parsed.Path, "/")
		if strings.HasSuffix(path, "/api/v3") {
			path = strings.TrimSuffix(path, "/api/v3")
		} else if strings.HasSuffix(path, "/api") {
			path = strings.TrimSuffix(path, "/api")
		}
		if strings.EqualFold(parsed.Host, "api.github.com") {
			parsed.Host = "github.com"
			path = ""
		}
		return fmt.Sprintf("%s://%s%s/%s/%s.git", parsed.Scheme, parsed.Host, path, url.PathEscape(owner), url.PathEscape(repo))
	}
	return fmt.Sprintf("https://github.com/%s/%s.git", url.PathEscape(owner), url.PathEscape(repo))
}

// CommitSHA resolves a branch, tag, or commit reference to a commit SHA.
func (c *Client) CommitSHA(ctx context.Context, owner, repo, ref, token string) (string, error) {
	path := fmt.Sprintf("/repos/%s/%s/commits/%s", url.PathEscape(owner), url.PathEscape(repo), url.PathEscape(ref))
	resp, err := c.do(ctx, http.MethodGet, path, nil, token, "")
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
		return "", fmt.Errorf("decode commit: %w", err)
	}
	if decoded.SHA == "" {
		return "", fmt.Errorf("GitHub returned an empty commit SHA")
	}
	return decoded.SHA, nil
}

// PullRequestDiff returns the unified diff for a pull request.
func (c *Client) PullRequestDiff(ctx context.Context, owner, repo string, number int, token string) (string, error) {
	path := fmt.Sprintf("/repos/%s/%s/pulls/%d", url.PathEscape(owner), url.PathEscape(repo), number)
	resp, err := c.do(ctx, http.MethodGet, path, nil, token, "application/vnd.github.v3.diff")
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", apiError(resp)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 10*1024*1024))
	if err != nil {
		return "", fmt.Errorf("read pull request diff: %w", err)
	}
	return string(data), nil
}

// DownloadTarball streams a repository tarball for a revision.
func (c *Client) DownloadTarball(ctx context.Context, owner, repo, ref, token string, dst io.Writer) error {
	path := fmt.Sprintf("/repos/%s/%s/tarball/%s", url.PathEscape(owner), url.PathEscape(repo), escapeGitRefPath(ref))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", c.APIVersion)
	req.Header.Set("User-Agent", c.UserAgent)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	client := *c.HTTP
	client.CheckRedirect = func(next *http.Request, via []*http.Request) error {
		if len(via) > 5 {
			return fmt.Errorf("too many redirects")
		}
		// GitHub redirects tarballs to codeload. Preserve the installation
		// token for GitHub-controlled hosts only.
		if len(via) > 0 && (next.URL.Host == via[0].URL.Host || strings.HasSuffix(next.URL.Host, ".github.com") || next.URL.Host == "github.com") {
			next.Header.Set("Authorization", via[0].Header.Get("Authorization"))
		}
		return nil
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("download tarball: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return apiError(resp)
	}
	if _, err := io.Copy(dst, resp.Body); err != nil {
		return fmt.Errorf("write tarball: %w", err)
	}
	return nil
}

// CheckRunRequest creates or updates a GitHub check run.
type CheckRunRequest struct {
	Name        string       `json:"name,omitempty"`
	HeadSHA     string       `json:"head_sha,omitempty"`
	DetailsURL  string       `json:"details_url,omitempty"`
	ExternalID  string       `json:"external_id,omitempty"`
	Status      string       `json:"status,omitempty"`
	Conclusion  string       `json:"conclusion,omitempty"`
	StartedAt   string       `json:"started_at,omitempty"`
	CompletedAt string       `json:"completed_at,omitempty"`
	Output      *CheckOutput `json:"output,omitempty"`
}

// CheckOutput is the human-facing check run output.
type CheckOutput struct {
	Title       string       `json:"title"`
	Summary     string       `json:"summary"`
	Text        string       `json:"text,omitempty"`
	Annotations []Annotation `json:"annotations,omitempty"`
}

// Annotation is one GitHub check annotation. GitHub accepts at most 50 per
// request.
type Annotation struct {
	Path            string `json:"path"`
	StartLine       int    `json:"start_line"`
	EndLine         int    `json:"end_line"`
	AnnotationLevel string `json:"annotation_level"`
	Message         string `json:"message"`
	Title           string `json:"title,omitempty"`
}

// EnsureCheckRun returns an existing check run with the same external ID, or
// creates a new one. This makes retries idempotent.
func (c *Client) EnsureCheckRun(ctx context.Context, owner, repo, token string, req CheckRunRequest) (int64, error) {
	if req.HeadSHA == "" || req.Name == "" {
		return 0, fmt.Errorf("check run name and head SHA are required")
	}
	existing, err := c.findCheckRun(ctx, owner, repo, token, req.HeadSHA, req.Name, req.ExternalID)
	if err != nil {
		return 0, err
	}
	if existing != 0 {
		return existing, nil
	}
	return c.CreateCheckRun(ctx, owner, repo, token, req)
}

func (c *Client) findCheckRun(ctx context.Context, owner, repo, token, ref, name, externalID string) (int64, error) {
	path := fmt.Sprintf("/repos/%s/%s/commits/%s/check-runs?check_name=%s&filter=all&per_page=100",
		url.PathEscape(owner), url.PathEscape(repo), url.PathEscape(ref), url.QueryEscape(name))
	resp, err := c.do(ctx, http.MethodGet, path, nil, token, "")
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return 0, apiError(resp)
	}
	var decoded struct {
		CheckRuns []struct {
			ID         int64  `json:"id"`
			ExternalID string `json:"external_id"`
		} `json:"check_runs"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(&decoded); err != nil {
		return 0, fmt.Errorf("decode check runs: %w", err)
	}
	for _, run := range decoded.CheckRuns {
		if externalID != "" && run.ExternalID == externalID {
			return run.ID, nil
		}
	}
	return 0, nil
}

// CreateCheckRun creates a check run and returns its ID.
func (c *Client) CreateCheckRun(ctx context.Context, owner, repo, token string, req CheckRunRequest) (int64, error) {
	path := fmt.Sprintf("/repos/%s/%s/check-runs", url.PathEscape(owner), url.PathEscape(repo))
	resp, err := c.doJSON(ctx, http.MethodPost, path, req, token)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return 0, apiError(resp)
	}
	var decoded struct {
		ID int64 `json:"id"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&decoded); err != nil {
		return 0, fmt.Errorf("decode check run: %w", err)
	}
	return decoded.ID, nil
}

// UpdateCheckRun updates a check run.
func (c *Client) UpdateCheckRun(ctx context.Context, owner, repo string, id int64, token string, req CheckRunRequest) error {
	path := fmt.Sprintf("/repos/%s/%s/check-runs/%d", url.PathEscape(owner), url.PathEscape(repo), id)
	resp, err := c.doJSON(ctx, http.MethodPatch, path, req, token)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return apiError(resp)
	}
	return nil
}

func (c *Client) do(ctx context.Context, method, path string, body io.Reader, token, accept string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, body)
	if err != nil {
		return nil, err
	}
	if accept == "" {
		accept = "application/vnd.github+json"
	}
	req.Header.Set("Accept", accept)
	req.Header.Set("X-GitHub-Api-Version", c.APIVersion)
	req.Header.Set("User-Agent", c.UserAgent)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	return c.HTTP.Do(req)
}

func (c *Client) doJSON(ctx context.Context, method, path string, value any, token string) (*http.Response, error) {
	data, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	return c.do(ctx, method, path, bytes.NewReader(data), token, "")
}

func (c *Client) appJWT(now time.Time) (string, error) {
	header := map[string]string{"alg": "RS256", "typ": "JWT"}
	claims := map[string]any{
		"iat": now.Add(-60 * time.Second).Unix(),
		"exp": now.Add(9 * time.Minute).Unix(),
		"iss": c.AppID,
	}
	headerJSON, err := json.Marshal(header)
	if err != nil {
		return "", err
	}
	claimsJSON, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	encodedHeader := base64.RawURLEncoding.EncodeToString(headerJSON)
	encodedClaims := base64.RawURLEncoding.EncodeToString(claimsJSON)
	signingInput := encodedHeader + "." + encodedClaims
	digest := sha256.Sum256([]byte(signingInput))
	signature, err := rsa.SignPKCS1v15(rand.Reader, c.key, crypto.SHA256, digest[:])
	if err != nil {
		return "", fmt.Errorf("sign app JWT: %w", err)
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(signature), nil
}

func parsePrivateKey(value string) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode([]byte(value))
	if block == nil {
		return nil, fmt.Errorf("GitHub App private key is not PEM encoded")
	}
	if key, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse GitHub App private key: %w", err)
	}
	key, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("GitHub App private key is not RSA")
	}
	return key, nil
}

type apiErrorBody struct {
	Message string `json:"message"`
}

// APIError is a non-2xx GitHub API response.
type APIError struct {
	StatusCode int
	Status     string
	Message    string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("GitHub API %s: %s", e.Status, e.Message)
}

// IsNotFound reports whether err is a GitHub 404 response.
func IsNotFound(err error) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound
}

func apiError(resp *http.Response) error {
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	var body apiErrorBody
	_ = json.Unmarshal(data, &body)
	message := strings.TrimSpace(body.Message)
	if message == "" {
		message = strings.TrimSpace(string(data))
	}
	if message == "" {
		message = resp.Status
	}
	return &APIError{StatusCode: resp.StatusCode, Status: resp.Status, Message: message}
}
