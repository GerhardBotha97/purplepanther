package aisast

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

const defaultMaxFileBytes = 128 * 1024

// Repo is a read-only view of a checkout. It rejects absolute paths, traversal,
// and symlinks so AI tools cannot escape the workspace.
type Repo struct {
	root string
}

// OpenRepo validates and opens a repository root.
func OpenRepo(root string) (*Repo, error) {
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, fmt.Errorf("resolve repository root: %w", err)
	}
	resolved, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return nil, fmt.Errorf("resolve repository root symlinks: %w", err)
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return nil, fmt.Errorf("stat repository root: %w", err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("repository root is not a directory")
	}
	return &Repo{root: resolved}, nil
}

// Root returns the resolved repository root.
func (r *Repo) Root() string { return r.root }

// ListFiles returns repository-relative files, skipping common dependency and
// build directories. It does not follow symlinks.
func (r *Repo) ListFiles(limit int) ([]string, error) {
	if limit <= 0 {
		limit = 200
	}
	var out []string
	err := filepath.WalkDir(r.root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			name := d.Name()
			if p != r.root && (name == ".git" || name == "node_modules" || name == "vendor" || name == ".venv" || name == "__pycache__" || name == "target" || name == "dist" || name == "build") {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		rel, err := filepath.Rel(r.root, p)
		if err != nil {
			return nil
		}
		out = append(out, filepath.ToSlash(rel))
		if len(out) >= limit {
			return io.EOF
		}
		return nil
	})
	if err != nil && err != io.EOF {
		return nil, fmt.Errorf("list files: %w", err)
	}
	sort.Strings(out)
	return out, nil
}

// ReadFile reads a UTF-8 text file with a byte cap. It returns truncated=true
// when the file was larger than maxBytes.
func (r *Repo) ReadFile(rel string, maxBytes int) (string, bool, error) {
	if maxBytes <= 0 {
		maxBytes = defaultMaxFileBytes
	}
	p, err := r.safePath(rel)
	if err != nil {
		return "", false, err
	}
	info, err := os.Lstat(p)
	if err != nil {
		return "", false, fmt.Errorf("stat %s: %w", rel, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return "", false, fmt.Errorf("%s is a symlink", rel)
	}
	if !info.Mode().IsRegular() {
		return "", false, fmt.Errorf("%s is not a regular file", rel)
	}
	f, err := os.Open(p)
	if err != nil {
		return "", false, fmt.Errorf("open %s: %w", rel, err)
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, int64(maxBytes)+1))
	if err != nil {
		return "", false, fmt.Errorf("read %s: %w", rel, err)
	}
	if bytes.IndexByte(data, 0) >= 0 {
		return "", false, fmt.Errorf("%s is binary", rel)
	}
	truncated := len(data) > maxBytes
	if truncated {
		data = data[:maxBytes]
	}
	return string(data), truncated, nil
}

// LineCount returns the number of lines in a file.
func (r *Repo) LineCount(rel string) (int, error) {
	p, err := r.safePath(rel)
	if err != nil {
		return 0, err
	}
	f, err := os.Open(p)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	count := 0
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 64*1024), 2*1024*1024)
	for scanner.Scan() {
		count++
	}
	return count, scanner.Err()
}

// Search runs a bounded regular-expression search over text files.
func (r *Repo) Search(expr string, limit int) ([]SearchHit, error) {
	if limit <= 0 {
		limit = 100
	}
	re, err := regexp.Compile(expr)
	if err != nil {
		return nil, fmt.Errorf("compile search: %w", err)
	}
	files, err := r.ListFiles(5000)
	if err != nil {
		return nil, err
	}
	var out []SearchHit
	for _, rel := range files {
		content, _, err := r.ReadFile(rel, defaultMaxFileBytes)
		if err != nil {
			continue
		}
		for i, line := range strings.Split(content, "\n") {
			if re.MatchString(line) {
				out = append(out, SearchHit{Path: rel, Line: i + 1, Text: line})
				if len(out) >= limit {
					return out, nil
				}
			}
		}
	}
	return out, nil
}

// SearchHit is one matching source line.
type SearchHit struct {
	Path string `json:"path"`
	Line int    `json:"line"`
	Text string `json:"text"`
}

// ChangedFiles extracts existing files named in a unified diff.
func (r *Repo) ChangedFiles(diff string) []string {
	seen := map[string]bool{}
	var out []string
	scanner := bufio.NewScanner(strings.NewReader(diff))
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		line := scanner.Text()
		if !strings.HasPrefix(line, "+++ ") {
			continue
		}
		name := strings.TrimSpace(strings.TrimPrefix(line, "+++ "))
		name = strings.TrimPrefix(name, "b/")
		if name == "/dev/null" || name == "" {
			continue
		}
		name = filepath.ToSlash(name)
		if seen[name] {
			continue
		}
		if _, err := r.safePath(name); err != nil {
			continue
		}
		seen[name] = true
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

func (r *Repo) safePath(rel string) (string, error) {
	if rel == "" {
		return "", fmt.Errorf("empty path")
	}
	if filepath.IsAbs(rel) {
		return "", fmt.Errorf("absolute paths are not allowed")
	}
	clean := filepath.Clean(filepath.FromSlash(rel))
	if clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("path escapes repository")
	}
	p := filepath.Join(r.root, clean)
	resolved, err := filepath.EvalSymlinks(p)
	if err != nil {
		return "", fmt.Errorf("resolve %s: %w", rel, err)
	}
	relRoot, err := filepath.Rel(r.root, resolved)
	if err != nil || relRoot == ".." || strings.HasPrefix(relRoot, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("path escapes repository")
	}
	return resolved, nil
}

var redactors = []struct {
	name string
	re   *regexp.Regexp
	repl string
}{
	{"private-key", regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`), "[REDACTED:PRIVATE_KEY]"},
	{"github-token", regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{20,})\b`), "[REDACTED:GITHUB_TOKEN]"},
	{"aws-access-key", regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`), "[REDACTED:AWS_ACCESS_KEY]"},
	{"slack-token", regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{10,}\b`), "[REDACTED:SLACK_TOKEN]"},
	{"stripe-key", regexp.MustCompile(`\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b`), "[REDACTED:STRIPE_KEY]"},
	{"google-api-key", regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`), "[REDACTED:GOOGLE_API_KEY]"},
}

// Redact removes high-confidence credential patterns before any model input.
// Betterleaks remains the detector of record; this is defense in depth.
func Redact(text string) string {
	for _, redactor := range redactors {
		text = redactor.re.ReplaceAllString(text, redactor.repl)
	}
	return text
}
