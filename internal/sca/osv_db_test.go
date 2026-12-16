package sca

import (
	"archive/zip"
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func makeTestOSVDBZip(t *testing.T, id string) []byte {
	t.Helper()
	var buffer bytes.Buffer
	writer := zip.NewWriter(&buffer)
	file, err := writer.Create(id + ".json")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fmt.Fprintf(file, `{"id":%q,"summary":"test","affected":[{"package":{"ecosystem":"npm","name":"lodash"}}]}`, id)
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return buffer.Bytes()
}

func TestSyncOSVDatabasesConditionalDownloadAndAtomicUpdate(t *testing.T) {
	var mu sync.Mutex
	etag := `"v1"`
	body := makeTestOSVDBZip(t, "GHSA-v1")
	fail := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/npm/all.zip" {
			http.NotFound(w, r)
			return
		}
		mu.Lock()
		currentETag, currentBody, shouldFail := etag, body, fail
		mu.Unlock()
		if shouldFail {
			http.Error(w, "upstream down", http.StatusBadGateway)
			return
		}
		w.Header().Set("ETag", currentETag)
		if r.Header.Get("If-None-Match") == currentETag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		_, _ = w.Write(currentBody)
	}))
	defer server.Close()

	dir := t.TempDir()
	opts := OSVDatabaseOptions{BaseURL: server.URL, Directory: dir, Ecosystems: []string{"npm"}, HTTPClient: server.Client()}
	results, err := SyncOSVDatabases(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 || results[0].Status != "downloaded" || results[0].Bytes == 0 {
		t.Fatalf("unexpected first sync: %+v", results)
	}
	archivePath := filepath.Join(dir, "osv-scalibr", "npm", "all.zip")
	data, err := os.ReadFile(archivePath)
	if err != nil || !bytes.Equal(data, body) {
		t.Fatalf("archive content mismatch: err=%v", err)
	}
	if _, err := os.Stat(archivePath + ".meta.json"); err != nil {
		t.Fatalf("metadata sidecar missing: %v", err)
	}

	results, err = SyncOSVDatabases(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if results[0].Status != "not_modified" || results[0].Bytes != int64(len(body)) {
		t.Fatalf("expected not_modified, got %+v", results[0])
	}

	mu.Lock()
	etag = `"v2"`
	body = makeTestOSVDBZip(t, "GHSA-v2")
	mu.Unlock()
	results, err = SyncOSVDatabases(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if results[0].Status != "downloaded" {
		t.Fatalf("expected update download, got %+v", results[0])
	}
	updated, _ := os.ReadFile(archivePath)
	if !bytes.Equal(updated, body) {
		t.Fatal("archive was not atomically updated")
	}

	previous := append([]byte(nil), updated...)
	mu.Lock()
	fail = true
	mu.Unlock()
	results, err = SyncOSVDatabases(context.Background(), opts)
	if err == nil || results[0].Status != "error" {
		t.Fatalf("expected sync error, got results=%+v err=%v", results, err)
	}
	preserved, _ := os.ReadFile(archivePath)
	if !bytes.Equal(preserved, previous) {
		t.Fatal("failed download corrupted existing archive")
	}
}

func TestSyncOSVDatabasesRejectsInvalidArchiveWithoutReplacingGoodFile(t *testing.T) {
	dir := t.TempDir()
	ecosystemDir := filepath.Join(dir, "osv-scalibr", "npm")
	if err := os.MkdirAll(ecosystemDir, 0o750); err != nil {
		t.Fatal(err)
	}
	existing := makeTestOSVDBZip(t, "GHSA-good")
	archivePath := filepath.Join(ecosystemDir, "all.zip")
	if err := os.WriteFile(archivePath, existing, 0o640); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("this is not a zip archive"))
	}))
	defer server.Close()
	results, err := SyncOSVDatabases(context.Background(), OSVDatabaseOptions{
		Directory: dir, BaseURL: server.URL, Ecosystems: []string{"npm"}, HTTPClient: server.Client(),
	})
	if err == nil || results[0].Status != "error" || !strings.Contains(results[0].Error, "invalid OSV database archive") {
		t.Fatalf("expected archive validation error, got results=%+v err=%v", results, err)
	}
	preserved, _ := os.ReadFile(archivePath)
	if !bytes.Equal(preserved, existing) {
		t.Fatal("invalid archive replaced the previous good database")
	}
}

func TestSyncOSVDatabasesRejectsInvalidEcosystemAndOversizedArchive(t *testing.T) {
	dir := t.TempDir()
	if _, err := SyncOSVDatabases(context.Background(), OSVDatabaseOptions{
		Directory: dir, BaseURL: "http://127.0.0.1:1", Ecosystems: []string{"../escape"},
	}); err == nil || !strings.Contains(err.Error(), "invalid ecosystem") {
		t.Fatalf("expected invalid ecosystem error, got %v", err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("0123456789"))
	}))
	defer server.Close()
	results, err := SyncOSVDatabases(context.Background(), OSVDatabaseOptions{
		Directory: dir, BaseURL: server.URL, Ecosystems: []string{"npm"}, MaxBytes: 4, HTTPClient: server.Client(),
	})
	if err == nil || results[0].Status != "error" || !strings.Contains(results[0].Error, "exceeded") {
		t.Fatalf("expected size error, got results=%+v err=%v", results, err)
	}
	if _, statErr := os.Stat(filepath.Join(dir, "osv-scalibr", "npm", "all.zip")); !os.IsNotExist(statErr) {
		t.Fatal("oversized archive should not be installed")
	}
	if _, err := SyncOSVDatabases(context.Background(), OSVDatabaseOptions{Ecosystems: []string{"npm"}}); err == nil {
		t.Fatal("missing directory should fail")
	}
}
