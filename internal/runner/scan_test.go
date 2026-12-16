package runner

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/purplepanther/purplepanther/internal/fetch"
	"github.com/purplepanther/purplepanther/internal/scanapi"
)

const betterleaksFixture = `{
  "schema_version": "1",
  "findings": [
    {
      "rule_id": "github-pat",
      "description": "GitHub personal access token",
      "match": {"value": "ghp_raw_secret_value", "fingerprint": "hmac-sha256:abc"},
      "location": {"path": "/workspace/config.txt", "start_line": 3, "end_line": 3},
      "severity": "high",
      "confidence": "high",
      "tags": ["github"]
    }
  ],
  "scan": {"state": "complete", "bytes_scanned": 2048, "num_findings": 1, "betterleaks_version": "v2.0.0"}
}`

const osvScannerFixture = `{
  "results": [
    {
      "source": {"path": "/workspace/package-lock.json", "type": "lockfile"},
      "packages": [
        {
          "package": {"name": "lodash", "version": "4.17.20", "ecosystem": "npm", "purl": "pkg:npm/lodash@4.17.20"},
          "vulnerabilities": [
            {
              "id": "GHSA-demo-lodash",
              "summary": "Prototype pollution in lodash",
              "details": "Crafted paths can mutate Object.prototype.",
              "aliases": ["CVE-2021-23337"],
              "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
              "affected": [
                {
                  "package": {"ecosystem": "npm", "name": "lodash", "purl": "pkg:npm/lodash"},
                  "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}]
                }
              ]
            }
          ],
          "groups": [{"ids": ["GHSA-demo-lodash"], "aliases": ["CVE-2021-23337"], "max_severity": "9.8"}]
        }
      ]
    }
  ],
  "experimental_config": {"licenses": {"summary": false, "allowlist": []}}
}`

const syftFixture = `{
  "artifacts": [
    {"id":"1","name":"lodash","version":"4.17.20","type":"npm","purl":"pkg:npm/lodash@4.17.20","licenses":[{"value":"MIT"}]},
    {"id":"2","name":"requests","version":"2.31.0","type":"python","purl":"pkg:pypi/requests@2.31.0","licenses":[{"value":"Apache-2.0"}]}
  ],
  "descriptor": {"name": "syft", "version": "1.57.2"}
}`

func writeFakeDocker(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	binary := filepath.Join(dir, "docker")
	script := `#!/bin/sh
LOG="${DOCKER_LOG:-/dev/null}"
{
  printf 'CMD'
  for a in "$@"; do
    printf '|%s' "$a"
  done
  printf '\n'
} >> "$LOG"

last=""
for a in "$@"; do last="$a"; done

case "$1" in
  info)
    if [ -n "$FAKE_DOCKER_INFO_FAIL" ]; then
      echo "docker daemon unavailable" >&2
      exit 1
    fi
    echo "test-docker-27"
    exit 0
    ;;
  image)
    if [ -n "$FAKE_IMAGE_MISSING" ]; then
      echo "no such image" >&2
      exit 1
    fi
    exit 0
    ;;
  pull)
    exit 0
    ;;
  ps)
    if [ -n "$FAKE_ORPHAN_CONTAINERS" ]; then
      printf '%s\n' "$FAKE_ORPHAN_CONTAINERS"
    fi
    exit 0
    ;;
  volume)
    if [ "$2" = "inspect" ] && [ -n "$FAKE_OSV_VOLUME_MISSING" ]; then
      echo "no such volume" >&2
      exit 1
    fi
    if [ "$2" = "ls" ] && [ -n "$FAKE_ORPHAN_VOLUMES" ]; then
      printf '%s\n' "$FAKE_ORPHAN_VOLUMES"
    fi
    exit 0
    ;;
  create)
    if [ -n "$FAKE_CREATE_FAIL" ]; then
      echo "create failed" >&2
      exit 1
    fi
    if [ -n "$FAKE_ENV_LOG" ]; then
      if [ -n "$BETTERLEAKS_FINGERPRINT_HMAC_KEY" ]; then
        echo "hmac-env=present" >> "$FAKE_ENV_LOG"
      else
        echo "hmac-env=absent" >> "$FAKE_ENV_LOG"
      fi
    fi
    exit 0
    ;;
  start)
    case "$last" in
      pp-scan-*)
        if [ -n "$FAKE_SCAN_SLEEP" ]; then sleep "$FAKE_SCAN_SLEEP" 2>/dev/null || true; fi
        ;;
      pp-verify-*)
        if [ -n "$FAKE_VERIFY_SLEEP" ]; then sleep "$FAKE_VERIFY_SLEEP" 2>/dev/null || true; fi
        ;;
    esac
    if [ -n "$FAKE_SCANNER_OUTPUT_FILE" ]; then
      cat "$FAKE_SCANNER_OUTPUT_FILE"
    elif [ -n "$FAKE_SCANNER_OUTPUT" ]; then
      printf '%s' "$FAKE_SCANNER_OUTPUT"
    fi
    if [ -n "$FAKE_SCANNER_STDERR" ]; then
      printf '%s' "$FAKE_SCANNER_STDERR" >&2
    fi
    exit "${FAKE_SCANNER_EXIT:-0}"
    ;;
  inspect)
    printf 'exited %s\n' "${FAKE_SCANNER_EXIT:-0}"
    exit 0
    ;;
  exec)
    case " $* " in
      *" tar "*) cat >/dev/null ;;
    esac
    exit 0
    ;;
esac
exit 0
`
	if err := os.WriteFile(binary, []byte(script), 0o750); err != nil {
		t.Fatal(err)
	}
	return binary
}

func setDockerLog(t *testing.T) string {
	t.Helper()
	logPath := filepath.Join(t.TempDir(), "docker.log")
	t.Setenv("DOCKER_LOG", logPath)
	return logPath
}

func readDockerLog(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return ""
		}
		t.Fatal(err)
	}
	return string(data)
}

type tarFile struct {
	name string
	body string
}

func makeWorkspaceArchive(t *testing.T, files ...tarFile) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, file := range files {
		header := &tar.Header{
			Name:     file.name,
			Typeflag: tar.TypeReg,
			Mode:     0o640,
			Size:     int64(len(file.body)),
		}
		if err := tw.WriteHeader(header); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(file.body)); err != nil {
			t.Fatal(err)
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

func makeScanRequest(t *testing.T, path string, spec scanapi.Spec, archive []byte) *http.Request {
	t.Helper()
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	specJSON, err := json.Marshal(spec)
	if err != nil {
		t.Fatal(err)
	}
	if err := writer.WriteField("spec", string(specJSON)); err != nil {
		t.Fatal(err)
	}
	part, err := writer.CreateFormFile("workspace", "workspace.tar.gz")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := part.Write(archive); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, path, &body)
	req.Header.Set("Content-Type", writer.FormDataContentType())
	req.Header.Set("Authorization", "Bearer token")
	return req
}

func makeVerifyRequest(t *testing.T, archive []byte) *http.Request {
	t.Helper()
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	specJSON, _ := json.Marshal(map[string]any{
		"projects": []map[string]any{{"path": ".", "runner": "python", "commands": []string{"true"}}},
	})
	if err := writer.WriteField("spec", string(specJSON)); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"baseline", "candidate"} {
		part, err := writer.CreateFormFile(field, field+".tar.gz")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := part.Write(archive); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/v1/verify", &body)
	req.Header.Set("Content-Type", writer.FormDataContentType())
	req.Header.Set("Authorization", "Bearer token")
	return req
}

func scanOptions(docker string) Options {
	return Options{
		Token:        "token",
		DockerBinary: docker,
		ScannerImages: map[string]string{
			scanapi.ScannerBetterleaks: "purplepanther-scanner-betterleaks:local",
			scanapi.ScannerSyft:        "purplepanther-scanner-syft:local",
		},
		Images: map[string]string{"python": "python:3-alpine"},
	}
}

func TestScanSecretsHardeningNormalizationAndNoSecretsLogged(t *testing.T) {
	docker := writeFakeDocker(t)
	logPath := setDockerLog(t)
	envLog := filepath.Join(t.TempDir(), "env.log")
	outputPath := filepath.Join(t.TempDir(), "betterleaks.json")
	if err := os.WriteFile(outputPath, []byte(betterleaksFixture), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("FAKE_SCANNER_OUTPUT_FILE", outputPath)
	t.Setenv("FAKE_SCANNER_EXIT", "1")
	t.Setenv("FAKE_ENV_LOG", envLog)

	var logs bytes.Buffer
	runner := New(Options{
		Token:        "token",
		DockerBinary: docker,
		Logger:       slog.New(slog.NewJSONHandler(&logs, nil)),
		ScannerImages: map[string]string{
			scanapi.ScannerBetterleaks: "purplepanther-scanner-betterleaks:local",
		},
	})
	archive := makeWorkspaceArchive(t, tarFile{name: "workspace/config.txt", body: "token = ghp_raw_secret_value"})
	hmacKey := "super-secret-hmac-key"
	diff := "diff --git a/config.txt b/config.txt\n+token = ghp_raw_secret_value\n"
	req := makeScanRequest(t, "/v1/scan", scanapi.Spec{
		Scanner:    scanapi.ScannerBetterleaks,
		Mode:       scanapi.ModeDiff,
		Diff:       diff,
		HMACKey:    hmacKey,
		Config:     "rules: []\n",
		ConfigName: "betterleaks.toml",
	}, archive)
	rec := httptest.NewRecorder()
	runner.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "ghp_raw_secret_value") {
		t.Fatalf("raw secret value leaked in response: %s", rec.Body.String())
	}
	var result scanapi.Result
	if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if result.Outcome != scanapi.OutcomeComplete || result.Scanner != scanapi.ScannerBetterleaks {
		t.Fatalf("unexpected result: %+v", result)
	}
	if result.ScannerVersion != "v2.0.0" || result.DurationMS < 0 {
		t.Fatalf("unexpected version/duration: %+v", result)
	}
	if len(result.Findings) != 1 {
		t.Fatalf("findings = %d, want 1", len(result.Findings))
	}
	finding := result.Findings[0]
	if finding.Path != "config.txt" || finding.RuleID != "github-pat" || finding.Severity != "high" || finding.Confidence != 0.9 {
		t.Fatalf("unexpected finding: %+v", finding)
	}

	dockerLog := readDockerLog(t, logPath)
	var createLine string
	for _, line := range strings.Split(dockerLog, "\n") {
		if strings.HasPrefix(line, "CMD|create|") {
			createLine = line
		}
	}
	if createLine == "" {
		t.Fatalf("no docker create recorded: %s", dockerLog)
	}
	for _, want := range []string{
		"|--network|none",
		"|--read-only",
		"|--cap-drop|ALL",
		"|--security-opt|no-new-privileges",
		"|--pids-limit|256",
		"|--memory|1g",
		"|--cpus|1",
		"|--user|65534:65534",
		"|--tmpfs|/tmp:",
		"|--interactive",
		"|--mount|type=volume,source=pp-scan-",
		",target=/workspace,readonly",
		",target=/config,readonly",
		"purplepanther-scanner-betterleaks:local",
		"|stdin|--git-diff",
		"|--redact",
		"|--validate=false",
		"|--analyze=false",
		"|--no-allow-signatures",
		"|--jobs|1",
		"|--config|/config/betterleaks.toml",
	} {
		if !strings.Contains(createLine, want) {
			t.Errorf("create args missing %q: %s", want, createLine)
		}
	}
	if strings.Contains(dockerLog, hmacKey) || strings.Contains(dockerLog, "ghp_raw_secret_value") {
		t.Fatalf("secret material leaked into docker arguments: %s", dockerLog)
	}
	if strings.Contains(createLine, "type=bind") {
		t.Fatalf("scanner container must not mount host bind paths: %s", createLine)
	}
	if !strings.Contains(dockerLog, "CMD|cp|") || !strings.Contains(dockerLog, ":/workspace") || !strings.Contains(dockerLog, ":/config") {
		t.Fatalf("workspace/config volumes were not populated: %s", dockerLog)
	}
	if !strings.Contains(dockerLog, "CMD|rm|-f|pp-scan-") || !strings.Contains(dockerLog, "-copy") {
		t.Fatalf("copy helper was not removed: %s", dockerLog)
	}
	if !strings.Contains(dockerLog, "CMD|start|-a|-i|") {
		t.Fatalf("diff scan should attach stdin: %s", dockerLog)
	}
	if !strings.Contains(dockerLog, "CMD|rm|-f|pp-scan-") || !strings.Contains(dockerLog, "CMD|volume|rm|-f|pp-scan-") {
		t.Fatalf("container/volume cleanup not recorded: %s", dockerLog)
	}
	envData, err := os.ReadFile(envLog)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(envData), "hmac-env=present") {
		t.Fatalf("HMAC environment was not passed to scanner container: %q", string(envData))
	}
	logData := logs.String()
	if strings.Contains(logData, hmacKey) || strings.Contains(logData, "ghp_raw_secret_value") || strings.Contains(logData, "diff --git") {
		t.Fatalf("sensitive scan spec leaked into logs: %s", logData)
	}
}

func TestScanSyftNormalization(t *testing.T) {
	docker := writeFakeDocker(t)
	logPath := setDockerLog(t)
	outputPath := filepath.Join(t.TempDir(), "syft.json")
	if err := os.WriteFile(outputPath, []byte(syftFixture), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("FAKE_SCANNER_OUTPUT_FILE", outputPath)
	runner := New(scanOptions(docker))
	archive := makeWorkspaceArchive(t, tarFile{name: "workspace/package-lock.json", body: "{}"})
	req := makeScanRequest(t, "/v1/scan/sbom", scanapi.Spec{}, archive)
	rec := httptest.NewRecorder()
	runner.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var result scanapi.Result
	if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if result.Scanner != scanapi.ScannerSyft || result.Outcome != scanapi.OutcomeComplete {
		t.Fatalf("unexpected result: %+v", result)
	}
	if result.ScannerVersion != "1.57.2" || len(result.Packages) != 2 {
		t.Fatalf("unexpected syft result: %+v", result)
	}
	if result.Packages[0].Name != "lodash" || result.Packages[1].Ecosystem != "PyPI" {
		t.Fatalf("unexpected packages: %+v", result.Packages)
	}
	dockerLog := readDockerLog(t, logPath)
	if !strings.Contains(dockerLog, "purplepanther-scanner-syft:local|/workspace|-o|syft-json|-q") {
		t.Fatalf("unexpected syft invocation: %s", dockerLog)
	}
	if !strings.Contains(dockerLog, "|--network|none") || !strings.Contains(dockerLog, ",target=/workspace,readonly") {
		t.Fatalf("syft container not hardened: %s", dockerLog)
	}
}

func TestRunnerRolesAndScanAuth(t *testing.T) {
	verifyOnly := New(Options{Token: "token", Role: RoleVerify})
	rec := httptest.NewRecorder()
	verifyOnly.Handler().ServeHTTP(rec, makeScanRequest(t, "/v1/scan", scanapi.Spec{Scanner: scanapi.ScannerBetterleaks}, makeWorkspaceArchive(t, tarFile{name: "workspace/a.txt", body: "a"})))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("verify-only scan status = %d, want 404", rec.Code)
	}
	rec = httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/verify", strings.NewReader(""))
	verifyOnly.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("verify-only verify unauthorized status = %d", rec.Code)
	}

	scanOnly := New(Options{Token: "token", Role: RoleScan})
	rec = httptest.NewRecorder()
	scanOnly.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/verify", strings.NewReader("")))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("scan-only verify status = %d, want 404", rec.Code)
	}
	rec = httptest.NewRecorder()
	scanReq := makeScanRequest(t, "/v1/scan", scanapi.Spec{Scanner: scanapi.ScannerBetterleaks}, makeWorkspaceArchive(t, tarFile{name: "workspace/a.txt", body: "a"}))
	scanReq.Header.Del("Authorization")
	scanOnly.Handler().ServeHTTP(rec, scanReq)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("scan-only scan unauthorized status = %d, want 401", rec.Code)
	}
	rec = httptest.NewRecorder()
	scanOnly.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"role":"scan"`) {
		t.Fatalf("healthz = %d %s", rec.Code, rec.Body.String())
	}
}

func TestScanRejectsTraversalAndOversizedArchives(t *testing.T) {
	docker := writeFakeDocker(t)
	logPath := setDockerLog(t)
	runner := New(Options{
		Token:         "token",
		DockerBinary:  docker,
		ScannerImages: map[string]string{scanapi.ScannerBetterleaks: "purplepanther-scanner-betterleaks:local"},
		UploadLimits:  fetch.Limits{MaxFiles: 10, MaxBytes: 5},
	})
	// Traversal entry.
	bad := makeWorkspaceArchive(t, tarFile{name: "workspace/../../escape.txt", body: "x"})
	rec := httptest.NewRecorder()
	runner.Handler().ServeHTTP(rec, makeScanRequest(t, "/v1/scan", scanapi.Spec{Scanner: scanapi.ScannerBetterleaks}, bad))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("traversal status = %d, body = %s", rec.Code, rec.Body.String())
	}
	// Oversized file.
	large := makeWorkspaceArchive(t, tarFile{name: "workspace/big.txt", body: "0123456789"})
	rec = httptest.NewRecorder()
	runner.Handler().ServeHTTP(rec, makeScanRequest(t, "/v1/scan", scanapi.Spec{Scanner: scanapi.ScannerBetterleaks}, large))
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "exceeds") {
		t.Fatalf("oversized status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(readDockerLog(t, logPath), "|create|") {
		t.Fatalf("docker create should not run for rejected archives")
	}
}

func TestScanTimeoutIsReportedAndContainerRemoved(t *testing.T) {
	docker := writeFakeDocker(t)
	logPath := setDockerLog(t)
	t.Setenv("FAKE_SCAN_SLEEP", "0.2")
	runner := New(Options{
		Token:         "token",
		DockerBinary:  docker,
		ScannerImages: map[string]string{scanapi.ScannerBetterleaks: "purplepanther-scanner-betterleaks:local"},
		ScanTimeout:   50 * time.Millisecond,
	})
	archive := makeWorkspaceArchive(t, tarFile{name: "workspace/a.txt", body: "a"})
	rec := httptest.NewRecorder()
	start := time.Now()
	runner.Handler().ServeHTTP(rec, makeScanRequest(t, "/v1/scan", scanapi.Spec{Scanner: scanapi.ScannerBetterleaks}, archive))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("timeout took too long: %s", elapsed)
	}
	var result scanapi.Result
	if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if result.Outcome != scanapi.OutcomeTimeout || result.Coverage.Status != "timeout" || len(result.Limitations) == 0 {
		t.Fatalf("unexpected timeout result: %+v", result)
	}
	if dockerLog := readDockerLog(t, logPath); !strings.Contains(dockerLog, "CMD|rm|-f|pp-scan-") || !strings.Contains(dockerLog, "CMD|volume|rm|-f|pp-scan-") {
		t.Fatalf("timed out container/volume was not removed: %s", dockerLog)
	}
}

func TestScanOutputCapReturnsError(t *testing.T) {
	docker := writeFakeDocker(t)
	logPath := setDockerLog(t)
	t.Setenv("FAKE_SCANNER_OUTPUT", strings.Repeat("x", 256))
	runner := New(Options{
		Token:              "token",
		DockerBinary:       docker,
		ScannerImages:      map[string]string{scanapi.ScannerBetterleaks: "purplepanther-scanner-betterleaks:local"},
		MaxScanOutputBytes: 32,
	})
	archive := makeWorkspaceArchive(t, tarFile{name: "workspace/a.txt", body: "a"})
	rec := httptest.NewRecorder()
	runner.Handler().ServeHTTP(rec, makeScanRequest(t, "/v1/scan", scanapi.Spec{Scanner: scanapi.ScannerBetterleaks}, archive))
	var result scanapi.Result
	if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if result.Outcome != scanapi.OutcomeError || !strings.Contains(strings.Join(result.Limitations, " "), "exceeded") {
		t.Fatalf("unexpected output cap result: %+v", result)
	}
	if !strings.Contains(readDockerLog(t, logPath), "CMD|rm|-f|pp-scan-") {
		t.Fatalf("output cap container not removed")
	}
}

func TestScanRequiresPinnedDigest(t *testing.T) {
	docker := writeFakeDocker(t)
	logPath := setDockerLog(t)
	runner := New(Options{
		Token:         "token",
		DockerBinary:  docker,
		RequireDigest: true,
		ScannerImages: map[string]string{scanapi.ScannerBetterleaks: "purplepanther-scanner-betterleaks:local"},
	})
	archive := makeWorkspaceArchive(t, tarFile{name: "workspace/a.txt", body: "a"})
	rec := httptest.NewRecorder()
	runner.Handler().ServeHTTP(rec, makeScanRequest(t, "/v1/scan", scanapi.Spec{Scanner: scanapi.ScannerBetterleaks}, archive))
	var result scanapi.Result
	if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if result.Outcome != scanapi.OutcomeError || !strings.Contains(strings.Join(result.Limitations, " "), "pinned by digest") {
		t.Fatalf("unexpected digest result: %+v", result)
	}
	if strings.Contains(readDockerLog(t, logPath), "|create|") {
		t.Fatalf("unpinned image should not launch a container")
	}
}

func TestScanConcurrencyPoolIsBounded(t *testing.T) {
	docker := writeFakeDocker(t)
	_ = setDockerLog(t)
	t.Setenv("FAKE_SCAN_SLEEP", "0.15")
	t.Setenv("FAKE_SCANNER_OUTPUT", `{"schema_version":"1","findings":[],"scan":{"state":"complete","bytes_scanned":0,"num_findings":0}}`)
	runner := New(Options{
		Token:           "token",
		DockerBinary:    docker,
		ScannerImages:   map[string]string{scanapi.ScannerBetterleaks: "purplepanther-scanner-betterleaks:local"},
		ScanConcurrency: 1,
	})
	archive := makeWorkspaceArchive(t, tarFile{name: "workspace/a.txt", body: "a"})
	start := time.Now()
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rec := httptest.NewRecorder()
			runner.Handler().ServeHTTP(rec, makeScanRequest(t, "/v1/scan", scanapi.Spec{Scanner: scanapi.ScannerBetterleaks}, archive))
			if rec.Code != http.StatusOK {
				t.Errorf("scan status = %d", rec.Code)
			}
		}()
	}
	wg.Wait()
	if elapsed := time.Since(start); elapsed < 250*time.Millisecond {
		t.Fatalf("scans did not serialize with ScanConcurrency=1: %s", elapsed)
	}
}

func TestVerifyAndScanUseSeparateConcurrencyPools(t *testing.T) {
	docker := writeFakeDocker(t)
	_ = setDockerLog(t)
	t.Setenv("FAKE_SCAN_SLEEP", "0.4")
	t.Setenv("FAKE_VERIFY_SLEEP", "0")
	t.Setenv("FAKE_SCANNER_OUTPUT", `{"schema_version":"1","findings":[],"scan":{"state":"complete","bytes_scanned":0,"num_findings":0}}`)
	runner := New(Options{
		Token:           "token",
		Role:            RoleAll,
		DockerBinary:    docker,
		Images:          map[string]string{"python": "python:3-alpine"},
		ScannerImages:   map[string]string{scanapi.ScannerBetterleaks: "purplepanther-scanner-betterleaks:local"},
		Concurrency:     1,
		ScanConcurrency: 1,
	})
	archive := makeWorkspaceArchive(t, tarFile{name: "workspace/a.txt", body: "a"})
	scanDone := make(chan int, 1)
	go func() {
		rec := httptest.NewRecorder()
		runner.Handler().ServeHTTP(rec, makeScanRequest(t, "/v1/scan", scanapi.Spec{Scanner: scanapi.ScannerBetterleaks}, archive))
		scanDone <- rec.Code
	}()
	time.Sleep(50 * time.Millisecond)
	verifyStart := time.Now()
	verifyRec := httptest.NewRecorder()
	runner.Handler().ServeHTTP(verifyRec, makeVerifyRequest(t, archive))
	verifyElapsed := time.Since(verifyStart)
	if verifyRec.Code != http.StatusOK {
		t.Fatalf("verify status = %d, body = %s", verifyRec.Code, verifyRec.Body.String())
	}
	if verifyElapsed > 250*time.Millisecond {
		t.Fatalf("verify request was blocked by scanner pool: %s", verifyElapsed)
	}
	if code := <-scanDone; code != http.StatusOK {
		t.Fatalf("scan status = %d", code)
	}
}

func TestScanHandlerRejectsInvalidSpec(t *testing.T) {
	docker := writeFakeDocker(t)
	runner := New(scanOptions(docker))
	archive := makeWorkspaceArchive(t, tarFile{name: "workspace/a.txt", body: "a"})
	rec := httptest.NewRecorder()
	runner.Handler().ServeHTTP(rec, makeScanRequest(t, "/v1/scan", scanapi.Spec{Scanner: "unknown"}, archive))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown scanner status = %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	runner.Handler().ServeHTTP(rec, makeScanRequest(t, "/v1/scan/secrets", scanapi.Spec{Scanner: scanapi.ScannerSyft}, archive))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("endpoint mismatch status = %d", rec.Code)
	}
}

func TestScanUploadFieldAliasWorkspaceTarGz(t *testing.T) {
	docker := writeFakeDocker(t)
	outputPath := filepath.Join(t.TempDir(), "syft.json")
	if err := os.WriteFile(outputPath, []byte(syftFixture), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("FAKE_SCANNER_OUTPUT_FILE", outputPath)
	runner := New(scanOptions(docker))
	archive := makeWorkspaceArchive(t, tarFile{name: "workspace/a.txt", body: "a"})
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	_ = writer.WriteField("spec", `{"scanner":"syft"}`)
	part, _ := writer.CreateFormFile("workspace.tar.gz", "workspace.tar.gz")
	_, _ = io.Copy(part, bytes.NewReader(archive))
	_ = writer.Close()
	req := httptest.NewRequest(http.MethodPost, "/v1/scan", &body)
	req.Header.Set("Content-Type", writer.FormDataContentType())
	req.Header.Set("Authorization", "Bearer token")
	rec := httptest.NewRecorder()
	runner.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var result scanapi.Result
	if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if result.Outcome != scanapi.OutcomeComplete || len(result.Packages) != 2 {
		t.Fatalf("unexpected result: %+v", result)
	}
}

func TestOSVScannerExecutorNormalizationAndMounts(t *testing.T) {
	docker := writeFakeDocker(t)
	logPath := setDockerLog(t)
	outputPath := filepath.Join(t.TempDir(), "osv.json")
	if err := os.WriteFile(outputPath, []byte(osvScannerFixture), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("FAKE_SCANNER_OUTPUT_FILE", outputPath)
	opts := scanOptions(docker)
	opts.ScannerImages[scanapi.ScannerOSV] = "purplepanther-scanner-osv:v2.7.1"
	opts.ScannerOSVDBVolume = "pp-osv-db"
	runner := New(opts)
	archive := makeWorkspaceArchive(t, tarFile{name: "workspace/package-lock.json", body: "{}"})
	rec := httptest.NewRecorder()
	runner.Handler().ServeHTTP(rec, makeScanRequest(t, "/v1/scan", scanapi.Spec{Scanner: scanapi.ScannerOSV}, archive))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var result scanapi.Result
	if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if result.Scanner != scanapi.ScannerOSV || result.Outcome != scanapi.OutcomeComplete {
		t.Fatalf("unexpected OSV result: %+v", result)
	}
	if result.ScannerVersion != "v2.7.1" || len(result.Findings) != 1 || len(result.Packages) != 1 {
		t.Fatalf("unexpected OSV normalization: %+v", result)
	}
	finding := result.Findings[0]
	if finding.Engine != "osv-scanner" || finding.RuleID != "GHSA-demo-lodash" || finding.Severity != "critical" || finding.Path != "package-lock.json" {
		t.Fatalf("unexpected OSV finding: %+v", finding)
	}
	if finding.Evidence["fixed_version"] != "4.17.21" || finding.Evidence["ecosystem"] != "npm" || finding.Evidence["name"] != "lodash" {
		t.Fatalf("unexpected OSV evidence: %+v", finding.Evidence)
	}
	if result.Packages[0].Ecosystem != "npm" || result.Packages[0].SourceFile != "package-lock.json" || result.Packages[0].PURL != "pkg:npm/lodash@4.17.20" {
		t.Fatalf("unexpected OSV package: %+v", result.Packages[0])
	}
	dockerLog := readDockerLog(t, logPath)
	createLine := ""
	for _, line := range strings.Split(dockerLog, "\n") {
		if strings.HasPrefix(line, "CMD|create|") && strings.Contains(line, "purplepanther-scanner-osv:v2.7.1") {
			createLine = line
		}
	}
	if createLine == "" {
		t.Fatalf("OSV scanner create not recorded: %s", dockerLog)
	}
	for _, want := range []string{
		"|--mount|type=volume,source=pp-osv-db,target=/osv-db,readonly",
		"|--network|none",
		"|--read-only",
		"|--cap-drop|ALL",
		"|-e|OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY",
		"|scan|source|--offline|--recursive|--format|json|--allow-no-lockfiles|/workspace",
	} {
		if !strings.Contains(createLine, want) {
			t.Errorf("OSV create args missing %q: %s", want, createLine)
		}
	}
	if !strings.Contains(dockerLog, "CMD|volume|inspect|pp-osv-db") {
		t.Fatalf("OSV database volume was not validated: %s", dockerLog)
	}
}

func TestOSVScannerNoSourcesIsIncomplete(t *testing.T) {
	docker := writeFakeDocker(t)
	_ = setDockerLog(t)
	t.Setenv("FAKE_SCANNER_OUTPUT", `{"results":[],"experimental_config":{"licenses":{"summary":false,"allowlist":[]}}}`)
	t.Setenv("FAKE_SCANNER_STDERR", "No package sources found\n")
	opts := scanOptions(docker)
	opts.ScannerImages[scanapi.ScannerOSV] = "purplepanther-scanner-osv:v2.7.1"
	opts.ScannerOSVDBVolume = "pp-osv-db"
	runner := New(opts)
	archive := makeWorkspaceArchive(t, tarFile{name: "workspace/README.md", body: "no lockfiles"})
	rec := httptest.NewRecorder()
	runner.Handler().ServeHTTP(rec, makeScanRequest(t, "/v1/scan", scanapi.Spec{Scanner: scanapi.ScannerOSV}, archive))
	var result scanapi.Result
	if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if result.Outcome != scanapi.OutcomeIncomplete || !strings.Contains(strings.Join(result.Limitations, " "), "no supported package sources") {
		t.Fatalf("unexpected no-sources result: %+v", result)
	}
}

func TestOSVScannerRequiresOfflineDatabaseVolume(t *testing.T) {
	opts := scanOptions(writeFakeDocker(t))
	opts.ScannerImages[scanapi.ScannerOSV] = "purplepanther-scanner-osv:v2.7.1"
	runner := New(opts)
	result := runner.Scan(context.Background(), scanapi.Spec{Scanner: scanapi.ScannerOSV}, t.TempDir(), "")
	if result.Outcome != scanapi.OutcomeError || !strings.Contains(strings.Join(result.Limitations, " "), "offline database volume is not configured") {
		t.Fatalf("unexpected missing-volume result: %+v", result)
	}
}

func TestScanSpecValidationLimits(t *testing.T) {
	if _, err := scanapi.NormalizeSpec(scanapi.Spec{Scanner: "semgrep"}); err == nil {
		t.Fatal("unknown scanner should be rejected")
	}
	if _, err := scanapi.NormalizeSpec(scanapi.Spec{Scanner: scanapi.ScannerBetterleaks, Mode: scanapi.ModeDiff}); err == nil {
		t.Fatal("diff mode without input should fail")
	}
	if _, err := scanapi.NormalizeSpec(scanapi.Spec{Scanner: scanapi.ScannerBetterleaks, Config: "x", ConfigName: "../evil"}); err == nil {
		t.Fatal("traversal config name should fail")
	}
	if _, err := scanapi.NormalizeSpec(scanapi.Spec{Scanner: scanapi.ScannerBetterleaks, History: true, MaxCommits: -1}); err == nil {
		t.Fatal("negative max commits should fail")
	}
	if _, err := scanapi.NormalizeSpec(scanapi.Spec{Scanner: scanapi.ScannerBetterleaks, History: true, MaxCommits: 6000}); err == nil {
		t.Fatal("over-cap max commits should fail")
	}
	spec, err := scanapi.NormalizeSpec(scanapi.Spec{Scanner: " Betterleaks ", HeadRevision: "abc"})
	if err != nil || spec.Mode != scanapi.ModeGit || spec.Scanner != scanapi.ScannerBetterleaks {
		t.Fatalf("unexpected normalized spec: %+v err=%v", spec, err)
	}
}

func TestBetterleaksGitModeIncludesMaxCommits(t *testing.T) {
	args := betterleaksExecutor().buildArgs(scanapi.Spec{
		Scanner:      scanapi.ScannerBetterleaks,
		Mode:         scanapi.ModeGit,
		History:      true,
		MaxCommits:   50,
		HeadRevision: "HEAD",
	}, "")
	joined := strings.Join(args, " ")
	for _, want := range []string{"git /workspace", "--revision HEAD", "--max-commits 50"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("scanner args missing %q: %v", want, args)
		}
	}
}
