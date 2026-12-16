package verify

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/purplepanther/purplepanther/internal/fetch"
)

func TestNormalizeAndValidateProjects(t *testing.T) {
	projects, err := NormalizeAndValidateProjects([]Project{{
		Path:     "./apps/web/",
		Runner:   "Node",
		Commands: []string{" npm test ", "npm run build"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if len(projects) != 1 || projects[0].Path != "apps/web" || projects[0].Runner != "node" || len(projects[0].Commands) != 2 {
		t.Fatalf("unexpected normalized projects: %+v", projects)
	}
	invalid := [][]Project{
		{},
		{{Path: "../etc", Runner: "python", Commands: []string{"echo nope"}}},
		{{Path: "/abs", Runner: "python", Commands: []string{"echo nope"}}},
		{{Path: ".", Runner: "ruby", Commands: []string{"ruby -v"}}},
		{{Path: ".", Runner: "python", Commands: nil}},
		{{Path: ".", Runner: "python", Commands: []string{"  "}}},
	}
	for _, projects := range invalid {
		if _, err := NormalizeAndValidateProjects(projects); err == nil {
			t.Errorf("expected invalid projects to be rejected: %+v", projects)
		}
	}
}

func TestWriteWorkspaceTarRoundTrip(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "tests"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "app.py"), []byte("print('ok')\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "tests", "test_app.py"), []byte("def test_ok(): pass\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	archivePath := filepath.Join(t.TempDir(), "workspace.tar.gz")
	file, err := os.Create(archivePath)
	if err != nil {
		t.Fatal(err)
	}
	gz := gzip.NewWriter(file)
	if err := WriteWorkspaceTar(root, gz, "workspace"); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	dest := t.TempDir()
	upload, err := os.Open(archivePath)
	if err != nil {
		t.Fatal(err)
	}
	defer upload.Close()
	if err := fetch.ExtractTarGz(upload, dest, fetch.DefaultLimits); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dest, "app.py"))
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "print('ok')\n" {
		t.Fatalf("unexpected file content: %q", string(data))
	}
	if _, err := os.Stat(filepath.Join(dest, "tests", "test_app.py")); err != nil {
		t.Fatalf("expected nested test file: %v", err)
	}
	// Ensure no symlinks or special entries were introduced.
	reader, err := os.Open(archivePath)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	gzReader, err := gzip.NewReader(reader)
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(gzReader)
	for {
		header, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if header.Typeflag != tar.TypeReg && header.Typeflag != tar.TypeDir {
			t.Fatalf("unexpected archive entry type: %v", header.Typeflag)
		}
	}
}

func TestWriteWorkspaceTarBounded(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "a.txt"), []byte("0123456789"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "b.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	var buf io.Writer = io.Discard
	if err := WriteWorkspaceTarBounded(root, buf, "workspace", fetch.Limits{MaxFiles: 2, MaxBytes: 100}); err != nil {
		t.Fatalf("within limits should pass: %v", err)
	}
	if err := WriteWorkspaceTarBounded(root, io.Discard, "workspace", fetch.Limits{MaxFiles: 1, MaxBytes: 100}); err == nil {
		t.Fatal("file limit should fail")
	}
	if err := WriteWorkspaceTarBounded(root, io.Discard, "workspace", fetch.Limits{MaxFiles: 10, MaxBytes: 5}); err == nil {
		t.Fatal("byte limit should fail")
	}
}

func TestClientVerifyMultipart(t *testing.T) {
	root := t.TempDir()
	baseline := filepath.Join(root, "baseline")
	candidate := filepath.Join(root, "candidate")
	if err := os.MkdirAll(baseline, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(candidate, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(baseline, "a.txt"), []byte("base\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(candidate, "a.txt"), []byte("cand\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/verify" {
			t.Errorf("unexpected path: %s", r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer token" {
			t.Errorf("unexpected auth: %q", r.Header.Get("Authorization"))
		}
		if err := r.ParseMultipartForm(16 << 20); err != nil {
			t.Errorf("parse multipart: %v", err)
			return
		}
		var spec Spec
		if err := json.Unmarshal([]byte(r.FormValue("spec")), &spec); err != nil {
			t.Errorf("decode spec: %v", err)
			return
		}
		if len(spec.Projects) != 1 || spec.Projects[0].Runner != "python" {
			t.Errorf("unexpected spec: %+v", spec)
		}
		for _, field := range []string{"baseline", "candidate"} {
			file, _, err := r.FormFile(field)
			if err != nil {
				t.Errorf("missing %s file: %v", field, err)
				return
			}
			data, _ := io.ReadAll(file)
			_ = file.Close()
			if len(data) == 0 {
				t.Errorf("empty %s archive", field)
			}
		}
		_ = json.NewEncoder(w).Encode(Result{Status: "passed", Summary: "ok"})
	}))
	defer server.Close()
	client := NewClient(server.URL, "token", 0)
	result, err := client.Verify(context.Background(), Spec{
		RemediationID: "r1",
		Projects:      []Project{{Path: ".", Runner: "python", Commands: []string{"true"}}},
	}, baseline, candidate)
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != "passed" || result.Summary != "ok" {
		t.Fatalf("unexpected result: %+v", result)
	}
}
