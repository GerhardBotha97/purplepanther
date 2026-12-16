// Package remote implements runner-backed deterministic scanner clients for
// the worker. Repository workspaces are streamed as bounded archives over an
// authenticated internal link; scanner binaries never run in the worker.
package remote

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/purplepanther/purplepanther/internal/fetch"
	"github.com/purplepanther/purplepanther/internal/scanapi"
	"github.com/purplepanther/purplepanther/internal/scanner"
	"github.com/purplepanther/purplepanther/internal/verify"
)

const maxScanResponseBytes = 128 << 20

// Client calls a PurplePanther runner's authenticated scan API.
type Client struct {
	BaseURL string
	Token   string
	HTTP    *http.Client
}

// NewClient creates a scan runner client.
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

// Scan uploads a bounded workspace archive and scan spec to the runner.
func (c *Client) Scan(ctx context.Context, spec scanapi.Spec, workspaceRoot string) (scanapi.Result, error) {
	if c == nil || c.BaseURL == "" {
		return scanapi.Result{}, fmt.Errorf("scan runner URL is not configured")
	}
	spec, err := scanapi.NormalizeSpec(spec)
	if err != nil {
		return scanapi.Result{}, err
	}
	specJSON, err := json.Marshal(spec)
	if err != nil {
		return scanapi.Result{}, fmt.Errorf("encode scan spec: %w", err)
	}

	bodyFile, err := os.CreateTemp("", "purplepanther-scan-request-*.tar.gz")
	if err != nil {
		return scanapi.Result{}, fmt.Errorf("create scan request: %w", err)
	}
	bodyPath := bodyFile.Name()
	defer os.Remove(bodyPath)
	defer bodyFile.Close()

	writer := multipart.NewWriter(bodyFile)
	if err := writer.WriteField("spec", string(specJSON)); err != nil {
		return scanapi.Result{}, fmt.Errorf("encode scan spec field: %w", err)
	}
	if err := writeWorkspacePart(writer, "workspace", workspaceRoot); err != nil {
		return scanapi.Result{}, err
	}
	if err := writer.Close(); err != nil {
		return scanapi.Result{}, fmt.Errorf("finish scan request: %w", err)
	}
	if _, err := bodyFile.Seek(0, io.SeekStart); err != nil {
		return scanapi.Result{}, fmt.Errorf("rewind scan request: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+"/v1/scan", bodyFile)
	if err != nil {
		return scanapi.Result{}, fmt.Errorf("create scan request: %w", err)
	}
	req.Header.Set("Content-Type", writer.FormDataContentType())
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	httpClient := c.HTTP
	if httpClient == nil {
		httpClient = http.DefaultClient
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return scanapi.Result{}, fmt.Errorf("scan runner request: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		data, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return scanapi.Result{}, fmt.Errorf("scan runner returned %s: %s", resp.Status, strings.TrimSpace(string(data)))
	}
	var result scanapi.Result
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxScanResponseBytes)).Decode(&result); err != nil {
		return scanapi.Result{}, fmt.Errorf("decode scan result: %w", err)
	}
	if result.Scanner == "" {
		result.Scanner = spec.Scanner
	}
	return result, nil
}

// ScanSyft runs a Syft SBOM scan on the runner.
func (c *Client) ScanSyft(ctx context.Context, workspaceRoot string) (scanapi.Result, error) {
	return c.Scan(ctx, scanapi.Spec{Scanner: scanapi.ScannerSyft}, workspaceRoot)
}

// ScanOSV runs an offline OSV-Scanner source scan on the runner.
func (c *Client) ScanOSV(ctx context.Context, workspaceRoot string) (scanapi.Result, error) {
	return c.Scan(ctx, scanapi.Spec{Scanner: scanapi.ScannerOSV}, workspaceRoot)
}

func writeWorkspacePart(writer *multipart.Writer, field, root string) error {
	part, err := writer.CreateFormFile(field, field+".tar.gz")
	if err != nil {
		return fmt.Errorf("create %s archive part: %w", field, err)
	}
	gz := gzip.NewWriter(part)
	if err := verify.WriteWorkspaceTarBounded(root, gz, "workspace", fetch.DefaultLimits); err != nil {
		_ = gz.Close()
		return fmt.Errorf("archive workspace: %w", err)
	}
	if err := gz.Close(); err != nil {
		return fmt.Errorf("close workspace archive: %w", err)
	}
	return nil
}

// SecretsAdapter implements scanner.Adapter using the runner scan API.
type SecretsAdapter struct {
	Client *Client
}

// NewSecretsAdapter creates a runner-backed Betterleaks adapter.
func NewSecretsAdapter(client *Client) *SecretsAdapter {
	return &SecretsAdapter{Client: client}
}

// Name implements scanner.Adapter.
func (a *SecretsAdapter) Name() string { return scanapi.ScannerBetterleaks }

// Scan implements scanner.Adapter.
func (a *SecretsAdapter) Scan(ctx context.Context, req scanner.Request) (scanner.Result, error) {
	if req.RepoPath == "" {
		return scanner.Result{}, fmt.Errorf("repository path is required")
	}
	spec := scanapi.Spec{
		Scanner:      scanapi.ScannerBetterleaks,
		BaseRevision: req.BaseRevision,
		HeadRevision: req.HeadRevision,
		History:      req.History,
		MaxCommits:   req.MaxCommits,
		HMACKey:      req.HMACKey,
	}
	switch {
	case req.Diff != "":
		spec.Mode = scanapi.ModeDiff
		spec.Diff = req.Diff
	case req.HeadRevision != "" || req.History:
		spec.Mode = scanapi.ModeGit
	default:
		spec.Mode = scanapi.ModeFilesystem
	}
	if req.ConfigPath != "" {
		file, err := os.Open(req.ConfigPath)
		if err != nil {
			return scanner.Result{}, fmt.Errorf("read betterleaks config: %w", err)
		}
		data, readErr := io.ReadAll(io.LimitReader(file, scanapi.MaxConfigBytes+1))
		closeErr := file.Close()
		if readErr != nil {
			return scanner.Result{}, fmt.Errorf("read betterleaks config: %w", readErr)
		}
		if closeErr != nil {
			return scanner.Result{}, fmt.Errorf("read betterleaks config: %w", closeErr)
		}
		if len(data) > scanapi.MaxConfigBytes {
			return scanner.Result{}, fmt.Errorf("betterleaks config exceeds %d bytes", scanapi.MaxConfigBytes)
		}
		spec.Config = string(data)
		spec.ConfigName = filepath.Base(req.ConfigPath)
	}
	response, err := a.Client.Scan(ctx, spec, req.RepoPath)
	if err != nil {
		return scanner.Result{}, err
	}
	return MapResult(response), nil
}

// MapResult converts the runner wire result into the worker's scanner.Result.
func MapResult(response scanapi.Result) scanner.Result {
	findings := make([]scanner.Finding, len(response.Findings))
	copy(findings, response.Findings)
	coverage := response.Coverage
	coverage.Warnings = append([]string(nil), response.Coverage.Warnings...)
	for _, limitation := range response.Limitations {
		coverage.Warnings = appendUnique(coverage.Warnings, limitation)
	}
	out := scanner.Result{
		Outcome:        OutcomeToScanner(response.Outcome),
		Findings:       findings,
		Coverage:       coverage,
		Diagnostics:    append([]string(nil), response.Diagnostics...),
		ScannerVersion: response.ScannerVersion,
	}
	if out.Coverage.Status == "" {
		out.Coverage.Status = string(response.Outcome)
	}
	return out
}

// OutcomeToScanner maps a runner scan outcome to the worker scanner contract.
func OutcomeToScanner(outcome scanapi.Outcome) scanner.Outcome {
	switch outcome {
	case scanapi.OutcomeComplete:
		return scanner.OutcomeSuccess
	case scanapi.OutcomeIncomplete:
		return scanner.OutcomeIncomplete
	case scanapi.OutcomeTimeout:
		return scanner.OutcomeTimeout
	default:
		return scanner.OutcomeError
	}
}

func appendUnique(values []string, value string) []string {
	if value == "" {
		return values
	}
	for _, existing := range values {
		if existing == value {
			return values
		}
	}
	return append(values, value)
}
