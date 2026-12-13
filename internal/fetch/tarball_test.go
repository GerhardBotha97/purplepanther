package fetch

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"testing"
)

func makeArchive(t *testing.T, entries []*tar.Header, bodies map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, header := range entries {
		if err := tw.WriteHeader(header); err != nil {
			t.Fatal(err)
		}
		if body, ok := bodies[header.Name]; ok {
			if _, err := tw.Write([]byte(body)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestExtractTarGzStripsRoot(t *testing.T) {
	data := makeArchive(t, []*tar.Header{
		{Name: "owner-repo-sha/", Typeflag: tar.TypeDir, Mode: 0o755},
		{Name: "owner-repo-sha/main.go", Typeflag: tar.TypeReg, Mode: 0o644, Size: 13},
		{Name: "owner-repo-sha/pkg/", Typeflag: tar.TypeDir, Mode: 0o755},
		{Name: "owner-repo-sha/pkg/a.txt", Typeflag: tar.TypeReg, Mode: 0o644, Size: 2},
	}, map[string]string{
		"owner-repo-sha/main.go":   "package main\n",
		"owner-repo-sha/pkg/a.txt": "ok",
	})
	dest := t.TempDir()
	if err := ExtractTarGz(bytes.NewReader(data), dest, DefaultLimits); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(filepath.Join(dest, "main.go"))
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != "package main\n" {
		t.Fatalf("unexpected body: %q", body)
	}
}

func TestExtractTarGzRejectsTraversal(t *testing.T) {
	data := makeArchive(t, []*tar.Header{
		{Name: "root/../../escape", Typeflag: tar.TypeReg, Mode: 0o644, Size: 1},
	}, map[string]string{"root/../../escape": "x"})
	if err := ExtractTarGz(bytes.NewReader(data), t.TempDir(), DefaultLimits); err == nil {
		t.Fatal("expected traversal to be rejected")
	}
}

func TestExtractTarGzSkipsLinks(t *testing.T) {
	data := makeArchive(t, []*tar.Header{
		{Name: "root/link", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"},
		{Name: "root/main.go", Typeflag: tar.TypeReg, Mode: 0o644, Size: 13},
	}, map[string]string{"root/main.go": "package main\n"})
	dest := t.TempDir()
	if err := ExtractTarGz(bytes.NewReader(data), dest, DefaultLimits); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dest, "link")); !os.IsNotExist(err) {
		t.Fatal("expected symlink to be skipped")
	}
	if _, err := os.Stat(filepath.Join(dest, "main.go")); err != nil {
		t.Fatal("expected regular file to be extracted")
	}
}
