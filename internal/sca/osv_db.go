package sca

import (
	"archive/zip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// OSVDatabaseOptions configures local offline OSV database synchronization in
// the OSV-Scanner layout ({dir}/osv-scalibr/{ecosystem}/all.zip).
type OSVDatabaseOptions struct {
	BaseURL    string
	Directory  string
	Ecosystems []string
	HTTPClient *http.Client
	MaxBytes   int64
}

// OSVDatabaseResult reports the outcome for one ecosystem database file.
type OSVDatabaseResult struct {
	Ecosystem string
	Status    string // downloaded, not_modified, error
	Path      string
	Bytes     int64
	Error     string
}

type osvDatabaseMetadata struct {
	URL          string `json:"url"`
	ETag         string `json:"etag,omitempty"`
	LastModified string `json:"last_modified,omitempty"`
	Bytes        int64  `json:"bytes"`
	UpdatedAt    string `json:"updated_at"`
}

var osvEcosystemPattern = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

// SyncOSVDatabases downloads or conditionally revalidates per-ecosystem
// all.zip archive files used by OSV-Scanner offline mode. Downloads are
// written atomically so a failed update never corrupts an existing database.
func SyncOSVDatabases(ctx context.Context, opts OSVDatabaseOptions) ([]OSVDatabaseResult, error) {
	if strings.TrimSpace(opts.Directory) == "" {
		return nil, fmt.Errorf("OSV database directory is not configured")
	}
	baseURL := strings.TrimRight(strings.TrimSpace(opts.BaseURL), "/")
	if baseURL == "" {
		baseURL = "https://osv-vulnerabilities.storage.googleapis.com"
	}
	maxBytes := opts.MaxBytes
	if maxBytes <= 0 {
		maxBytes = 1 << 30
	}
	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Minute}
	}
	seen := map[string]bool{}
	ecosystems := make([]string, 0, len(opts.Ecosystems))
	for _, value := range opts.Ecosystems {
		value = strings.TrimSpace(value)
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		ecosystems = append(ecosystems, value)
	}
	results := make([]OSVDatabaseResult, 0, len(ecosystems))
	var combined error
	for _, ecosystem := range ecosystems {
		result, err := syncOSVEcosystemDatabase(ctx, client, baseURL, opts.Directory, ecosystem, maxBytes)
		if err != nil {
			result.Ecosystem = ecosystem
			if result.Status == "" {
				result.Status = "error"
			}
			if result.Error == "" {
				result.Error = err.Error()
			}
			combined = errors.Join(combined, fmt.Errorf("sync OSV database %s: %w", ecosystem, err))
		}
		results = append(results, result)
	}
	return results, combined
}

func syncOSVEcosystemDatabase(ctx context.Context, client *http.Client, baseURL, directory, ecosystem string, maxBytes int64) (OSVDatabaseResult, error) {
	result := OSVDatabaseResult{Ecosystem: ecosystem}
	if !osvEcosystemPattern.MatchString(ecosystem) {
		result.Status = "error"
		result.Error = "invalid ecosystem name"
		return result, fmt.Errorf("invalid ecosystem name %q", ecosystem)
	}
	ecosystemDir := filepath.Join(directory, "osv-scalibr", ecosystem)
	if err := os.MkdirAll(ecosystemDir, 0o750); err != nil {
		result.Status = "error"
		result.Error = err.Error()
		return result, err
	}
	archivePath := filepath.Join(ecosystemDir, "all.zip")
	metaPath := archivePath + ".meta.json"
	result.Path = archivePath
	archiveURL := baseURL + "/" + url.PathEscape(ecosystem) + "/all.zip"

	var metadata osvDatabaseMetadata
	hasMetadata := false
	if data, err := os.ReadFile(metaPath); err == nil {
		if json.Unmarshal(data, &metadata) == nil && metadata.URL == archiveURL {
			hasMetadata = true
		}
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, archiveURL, nil)
	if err != nil {
		result.Status = "error"
		result.Error = err.Error()
		return result, err
	}
	request.Header.Set("User-Agent", "purplepanther-osv-db-sync/1")
	if hasMetadata {
		if metadata.ETag != "" {
			request.Header.Set("If-None-Match", metadata.ETag)
		}
		if metadata.LastModified != "" {
			request.Header.Set("If-Modified-Since", metadata.LastModified)
		}
	}
	response, err := client.Do(request)
	if err != nil {
		result.Status = "error"
		result.Error = err.Error()
		return result, err
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusNotModified {
		if info, statErr := os.Stat(archivePath); statErr == nil && info.Mode().IsRegular() {
			result.Status = "not_modified"
			result.Bytes = info.Size()
			return result, nil
		}
		// Cached file is gone; retry once without conditional headers.
		return syncOSVEcosystemDatabaseNoCache(ctx, client, ecosystem, maxBytes, archivePath, metaPath, archiveURL)
	}
	if response.StatusCode != http.StatusOK {
		message := fmt.Sprintf("OSV database host returned %s", response.Status)
		result.Status = "error"
		result.Error = message
		return result, fmt.Errorf("%s", message)
	}
	return installOSVDatabaseArchive(ctx, response.Body, ecosystemDir, archivePath, metaPath, archiveURL, ecosystem, response.Header.Get("ETag"), response.Header.Get("Last-Modified"), maxBytes)
}

func syncOSVEcosystemDatabaseNoCache(ctx context.Context, client *http.Client, ecosystem string, maxBytes int64, archivePath, metaPath, archiveURL string) (OSVDatabaseResult, error) {
	result := OSVDatabaseResult{Ecosystem: ecosystem, Path: archivePath}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, archiveURL, nil)
	if err != nil {
		result.Status = "error"
		result.Error = err.Error()
		return result, err
	}
	request.Header.Set("User-Agent", "purplepanther-osv-db-sync/1")
	response, err := client.Do(request)
	if err != nil {
		result.Status = "error"
		result.Error = err.Error()
		return result, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		message := fmt.Sprintf("OSV database host returned %s", response.Status)
		result.Status = "error"
		result.Error = message
		return result, fmt.Errorf("%s", message)
	}
	return installOSVDatabaseArchive(ctx, response.Body, filepath.Dir(archivePath), archivePath, metaPath, archiveURL, ecosystem, response.Header.Get("ETag"), response.Header.Get("Last-Modified"), maxBytes)
}

func installOSVDatabaseArchive(ctx context.Context, body io.Reader, ecosystemDir, archivePath, metaPath, archiveURL, ecosystem, etag, lastModified string, maxBytes int64) (OSVDatabaseResult, error) {
	result := OSVDatabaseResult{Ecosystem: ecosystem, Path: archivePath}
	if err := ctx.Err(); err != nil {
		result.Status = "error"
		result.Error = err.Error()
		return result, err
	}
	tempFile, err := os.CreateTemp(ecosystemDir, ".all-*.zip.tmp")
	if err != nil {
		result.Status = "error"
		result.Error = err.Error()
		return result, err
	}
	tempPath := tempFile.Name()
	cleanup := func() {
		_ = tempFile.Close()
		_ = os.Remove(tempPath)
	}
	written, copyErr := io.Copy(tempFile, io.LimitReader(body, maxBytes+1))
	if copyErr != nil {
		cleanup()
		result.Status = "error"
		result.Error = copyErr.Error()
		return result, copyErr
	}
	if written > maxBytes {
		cleanup()
		message := fmt.Sprintf("OSV database %s exceeded %d bytes", ecosystem, maxBytes)
		result.Status = "error"
		result.Error = message
		return result, fmt.Errorf("%s", message)
	}
	if err := tempFile.Sync(); err != nil {
		cleanup()
		result.Status = "error"
		result.Error = err.Error()
		return result, err
	}
	if err := tempFile.Close(); err != nil {
		_ = os.Remove(tempPath)
		result.Status = "error"
		result.Error = err.Error()
		return result, err
	}
	if err := validateOSVArchive(tempPath); err != nil {
		cleanup()
		result.Status = "error"
		result.Error = err.Error()
		return result, err
	}
	if err := os.Chmod(tempPath, 0o640); err != nil {
		_ = os.Remove(tempPath)
		result.Status = "error"
		result.Error = err.Error()
		return result, err
	}
	if err := os.Rename(tempPath, archivePath); err != nil {
		_ = os.Remove(tempPath)
		result.Status = "error"
		result.Error = err.Error()
		return result, err
	}
	metadata := osvDatabaseMetadata{
		URL:          archiveURL,
		ETag:         etag,
		LastModified: lastModified,
		Bytes:        written,
		UpdatedAt:    time.Now().UTC().Format(time.RFC3339),
	}
	if data, err := json.Marshal(metadata); err == nil {
		metaTemp, err := os.CreateTemp(ecosystemDir, ".meta-*.json.tmp")
		if err == nil {
			metaTempPath := metaTemp.Name()
			_, writeErr := metaTemp.Write(data)
			closeErr := metaTemp.Close()
			if writeErr == nil && closeErr == nil {
				_ = os.Rename(metaTempPath, metaPath)
			} else {
				_ = os.Remove(metaTempPath)
			}
		}
	}
	result.Status = "downloaded"
	result.Bytes = written
	return result, nil
}

func validateOSVArchive(path string) error {
	archive, err := zip.OpenReader(path)
	if err != nil {
		return fmt.Errorf("invalid OSV database archive: %w", err)
	}
	defer archive.Close()
	entryCount := 0
	for _, entry := range archive.File {
		name := strings.ReplaceAll(entry.Name, "\\", "/")
		clean := filepath.ToSlash(filepath.Clean(name))
		if name == "" || strings.HasPrefix(name, "/") || clean == ".." || strings.HasPrefix(clean, "../") {
			return fmt.Errorf("invalid OSV database archive entry %q", entry.Name)
		}
		if entry.FileInfo().IsDir() {
			continue
		}
		if !strings.HasSuffix(strings.ToLower(name), ".json") {
			continue
		}
		entryCount++
	}
	if entryCount == 0 {
		return fmt.Errorf("invalid OSV database archive: no advisory JSON entries")
	}
	return nil
}
