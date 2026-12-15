package verify

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"os"
	"strings"
	"time"
)

// Client calls a PurplePanther verification runner service.
type Client struct {
	BaseURL string
	Token   string
	HTTP    *http.Client
}

// NewClient creates a runner client. The worker never executes repository
// commands itself; it sends baseline and candidate workspaces to the runner.
func NewClient(baseURL, token string, timeout time.Duration) *Client {
	if timeout <= 0 {
		timeout = 10 * time.Minute
	}
	return &Client{
		BaseURL: strings.TrimRight(baseURL, "/"),
		Token:   token,
		HTTP:    &http.Client{Timeout: timeout},
	}
}

// Verify runs baseline and candidate verification through the runner service.
func (c *Client) Verify(ctx context.Context, spec Spec, baselineRoot, candidateRoot string) (Result, error) {
	if c == nil || c.BaseURL == "" {
		return Result{}, fmt.Errorf("verification runner URL is not configured")
	}
	projects, err := NormalizeAndValidateProjects(spec.Projects)
	if err != nil {
		return Result{}, err
	}
	spec.Projects = projects
	specJSON, err := json.Marshal(spec)
	if err != nil {
		return Result{}, fmt.Errorf("encode verification spec: %w", err)
	}

	bodyFile, err := os.CreateTemp("", "purplepanther-verify-request-*.tar.gz")
	if err != nil {
		return Result{}, fmt.Errorf("create verification request: %w", err)
	}
	bodyPath := bodyFile.Name()
	defer os.Remove(bodyPath)
	defer bodyFile.Close()

	writer := multipart.NewWriter(bodyFile)
	if err := writer.WriteField("spec", string(specJSON)); err != nil {
		return Result{}, fmt.Errorf("encode verification spec field: %w", err)
	}
	if err := writeWorkspacePart(writer, "baseline", baselineRoot); err != nil {
		return Result{}, err
	}
	if err := writeWorkspacePart(writer, "candidate", candidateRoot); err != nil {
		return Result{}, err
	}
	if err := writer.Close(); err != nil {
		return Result{}, fmt.Errorf("finish verification request: %w", err)
	}
	if _, err := bodyFile.Seek(0, io.SeekStart); err != nil {
		return Result{}, fmt.Errorf("rewind verification request: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+"/v1/verify", bodyFile)
	if err != nil {
		return Result{}, fmt.Errorf("create verification request: %w", err)
	}
	req.Header.Set("Content-Type", writer.FormDataContentType())
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return Result{}, fmt.Errorf("verification runner request: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		data, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return Result{}, fmt.Errorf("verification runner returned %s: %s", resp.Status, strings.TrimSpace(string(data)))
	}
	var result Result
	if err := json.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(&result); err != nil {
		return Result{}, fmt.Errorf("decode verification result: %w", err)
	}
	return result, nil
}

func writeWorkspacePart(writer *multipart.Writer, field, root string) error {
	part, err := writer.CreateFormFile(field, field+".tar.gz")
	if err != nil {
		return fmt.Errorf("create %s archive part: %w", field, err)
	}
	gz := gzip.NewWriter(part)
	if err := WriteWorkspaceTar(root, gz, "workspace"); err != nil {
		_ = gz.Close()
		return fmt.Errorf("archive %s workspace: %w", field, err)
	}
	if err := gz.Close(); err != nil {
		return fmt.Errorf("close %s archive: %w", field, err)
	}
	return nil
}
