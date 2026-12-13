// Package fetch contains bounded repository acquisition and archive extraction.
package fetch

import (
	"archive/tar"
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// Limits bounds archive extraction.
type Limits struct {
	MaxFiles int
	MaxBytes int64
}

// DefaultLimits are conservative bounds for a pull request checkout.
var DefaultLimits = Limits{MaxFiles: 20000, MaxBytes: 200 * 1024 * 1024}

// ExtractTarGz extracts a GitHub repository tarball, stripping its single
// top-level directory. It rejects absolute paths, traversal, links, and
// archives that exceed the limits.
func ExtractTarGz(r io.Reader, dest string, limits Limits) error {
	if limits.MaxFiles <= 0 {
		limits = DefaultLimits
	}
	if err := os.MkdirAll(dest, 0o750); err != nil {
		return fmt.Errorf("create destination: %w", err)
	}
	gz, err := gzip.NewReader(r)
	if err != nil {
		return fmt.Errorf("open gzip: %w", err)
	}
	defer gz.Close()

	tr := tar.NewReader(gz)
	var files int
	var total int64
	for {
		header, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("read tar: %w", err)
		}

		name := path.Clean(strings.TrimSpace(header.Name))
		if name == "." || name == "" || strings.HasPrefix(name, "/") || name == ".." || strings.HasPrefix(name, "../") {
			return fmt.Errorf("unsafe archive path %q", header.Name)
		}
		// GitHub tarballs have one top-level directory. Strip it.
		slash := strings.IndexByte(name, '/')
		if slash < 0 {
			continue
		}
		rel := name[slash+1:]
		if rel == "" || rel == "." {
			continue
		}
		target, err := safeJoin(dest, rel)
		if err != nil {
			return err
		}

		switch header.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o750); err != nil {
				return fmt.Errorf("create directory %s: %w", rel, err)
			}
		case tar.TypeReg, tar.TypeRegA:
			files++
			if files > limits.MaxFiles {
				return fmt.Errorf("archive exceeds %d files", limits.MaxFiles)
			}
			if err := os.MkdirAll(filepath.Dir(target), 0o750); err != nil {
				return fmt.Errorf("create parent %s: %w", rel, err)
			}
			file, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o640)
			if err != nil {
				return fmt.Errorf("create file %s: %w", rel, err)
			}
			remaining := limits.MaxBytes - total
			if remaining <= 0 {
				file.Close()
				return fmt.Errorf("archive exceeds %d bytes", limits.MaxBytes)
			}
			written, copyErr := io.CopyN(file, tr, remaining+1)
			closeErr := file.Close()
			if copyErr != nil && copyErr != io.EOF {
				return fmt.Errorf("write file %s: %w", rel, copyErr)
			}
			if written > remaining {
				return fmt.Errorf("archive exceeds %d bytes", limits.MaxBytes)
			}
			total += written
			if closeErr != nil {
				return fmt.Errorf("close file %s: %w", rel, closeErr)
			}
		case tar.TypeSymlink, tar.TypeLink:
			// Links are not needed by the analyzers and could escape the
			// workspace. Skip them rather than failing the whole checkout.
			continue
		default:
			// Devices, FIFOs, and other special entries are not repository
			// content and are ignored.
		}
	}
	return nil
}

func safeJoin(root, rel string) (string, error) {
	clean := filepath.Clean(filepath.FromSlash(rel))
	if clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) || filepath.IsAbs(clean) {
		return "", fmt.Errorf("unsafe archive path %q", rel)
	}
	target := filepath.Join(root, clean)
	rootAbs, err := filepath.Abs(root)
	if err != nil {
		return "", err
	}
	targetAbs, err := filepath.Abs(target)
	if err != nil {
		return "", err
	}
	relPath, err := filepath.Rel(rootAbs, targetAbs)
	if err != nil || relPath == ".." || strings.HasPrefix(relPath, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("archive path escapes destination: %q", rel)
	}
	return target, nil
}
