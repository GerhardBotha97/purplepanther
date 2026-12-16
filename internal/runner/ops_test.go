package runner

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/purplepanther/purplepanther/internal/scanapi"
)

func TestRunnerReadyzChecksDockerAndImages(t *testing.T) {
	docker := writeFakeDocker(t)
	_ = setDockerLog(t)
	runner := New(Options{
		Token:        "token",
		Role:         RoleScan,
		DockerBinary: docker,
		ScannerImages: map[string]string{
			scanapi.ScannerBetterleaks: "purplepanther-scanner-betterleaks:local",
		},
	})
	rec := httptest.NewRecorder()
	runner.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("ready status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var ready map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &ready); err != nil {
		t.Fatal(err)
	}
	if ready["status"] != "ready" || ready["docker_version"] != "test-docker-27" || ready["images_checked"] != float64(1) {
		t.Fatalf("unexpected readiness body: %+v", ready)
	}

	t.Setenv("FAKE_DOCKER_INFO_FAIL", "1")
	rec = httptest.NewRecorder()
	runner.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "docker daemon unavailable") {
		t.Fatalf("docker failure readiness = %d %s", rec.Code, rec.Body.String())
	}
	t.Setenv("FAKE_DOCKER_INFO_FAIL", "")

	t.Setenv("FAKE_IMAGE_MISSING", "1")
	rec = httptest.NewRecorder()
	runner.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "not present") {
		t.Fatalf("missing image readiness = %d %s", rec.Code, rec.Body.String())
	}
	t.Setenv("FAKE_IMAGE_MISSING", "")

	unpinned := New(Options{
		Token:         "token",
		Role:          RoleScan,
		DockerBinary:  docker,
		RequireDigest: true,
		ScannerImages: map[string]string{scanapi.ScannerBetterleaks: "significant/scan:latest"},
	})
	rec = httptest.NewRecorder()
	unpinned.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "pinned by digest") {
		t.Fatalf("digest readiness = %d %s", rec.Code, rec.Body.String())
	}
}

func TestReapOrphansSkipsActiveResources(t *testing.T) {
	docker := writeFakeDocker(t)
	logPath := setDockerLog(t)
	t.Setenv("FAKE_ORPHAN_CONTAINERS", "pp-scan-stale\npp-scan-active")
	t.Setenv("FAKE_ORPHAN_VOLUMES", "pp-scan-stale-workspace\npp-scan-active-workspace\nunrelated-volume")
	runner := New(scanOptions(docker))
	runner.trackContainer("pp-scan-active")
	runner.trackVolume("pp-scan-active-workspace")
	removed, err := runner.ReapOrphans(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if removed != 2 {
		t.Fatalf("removed = %d, want 2", removed)
	}
	dockerLog := readDockerLog(t, logPath)
	if !strings.Contains(dockerLog, "CMD|rm|-f|pp-scan-stale") || !strings.Contains(dockerLog, "CMD|volume|rm|-f|pp-scan-stale-workspace") {
		t.Fatalf("stale resources were not removed: %s", dockerLog)
	}
	if strings.Contains(dockerLog, "CMD|rm|-f|pp-scan-active") || strings.Contains(dockerLog, "volume|rm|-f|pp-scan-active") || strings.Contains(dockerLog, "unrelated-volume") {
		t.Fatalf("active or unrelated resources were removed: %s", dockerLog)
	}
	metrics := httptest.NewRecorder()
	runner.Handler().ServeHTTP(metrics, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if !strings.Contains(metrics.Body.String(), "purplepanther_runner_orphans_removed_total 2") {
		t.Fatalf("orphan metric missing: %s", metrics.Body.String())
	}
}

func TestCleanupActiveRemovesTrackedResources(t *testing.T) {
	docker := writeFakeDocker(t)
	logPath := setDockerLog(t)
	runner := New(scanOptions(docker))
	runner.trackContainer("pp-scan-tracked")
	runner.trackVolume("pp-scan-tracked-workspace")
	removed, err := runner.CleanupActive(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if removed != 2 {
		t.Fatalf("removed = %d, want 2", removed)
	}
	dockerLog := readDockerLog(t, logPath)
	if !strings.Contains(dockerLog, "CMD|rm|-f|pp-scan-tracked") || !strings.Contains(dockerLog, "CMD|volume|rm|-f|pp-scan-tracked-workspace") {
		t.Fatalf("tracked resources not removed: %s", dockerLog)
	}
	removed, err = runner.CleanupActive(t.Context())
	if err != nil || removed != 0 {
		t.Fatalf("second cleanup = %d, %v", removed, err)
	}
}

func TestRetryableInfrastructureFailureReturns503(t *testing.T) {
	docker := writeFakeDocker(t)
	_ = setDockerLog(t)
	t.Setenv("FAKE_CREATE_FAIL", "1")
	runner := New(scanOptions(docker))
	archive := makeWorkspaceArchive(t, tarFile{name: "workspace/a.txt", body: "a"})
	rec := httptest.NewRecorder()
	runner.Handler().ServeHTTP(rec, makeScanRequest(t, "/v1/scan", scanapi.Spec{Scanner: scanapi.ScannerBetterleaks}, archive))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503, body = %s", rec.Code, rec.Body.String())
	}
	var result scanapi.Result
	if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if result.Outcome != scanapi.OutcomeError || !result.Retryable || !strings.Contains(strings.Join(result.Limitations, " "), "create failed") {
		t.Fatalf("unexpected retryable failure result: %+v", result)
	}
}

func TestRunnerMetricsRecordScansAndVerify(t *testing.T) {
	docker := writeFakeDocker(t)
	_ = setDockerLog(t)
	outputPath := filepath.Join(t.TempDir(), "betterleaks.json")
	if err := os.WriteFile(outputPath, []byte(betterleaksFixture), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("FAKE_SCANNER_OUTPUT_FILE", outputPath)
	runner := New(scanOptions(docker))
	archive := makeWorkspaceArchive(t, tarFile{name: "workspace/a.txt", body: "a"})
	rec := httptest.NewRecorder()
	runner.Handler().ServeHTTP(rec, makeScanRequest(t, "/v1/scan", scanapi.Spec{Scanner: scanapi.ScannerBetterleaks}, archive))
	if rec.Code != http.StatusOK {
		t.Fatalf("scan status = %d, body = %s", rec.Code, rec.Body.String())
	}
	verifyRec := httptest.NewRecorder()
	runner.Handler().ServeHTTP(verifyRec, makeVerifyRequest(t, archive))
	if verifyRec.Code != http.StatusOK {
		t.Fatalf("verify status = %d, body = %s", verifyRec.Code, verifyRec.Body.String())
	}
	metrics := httptest.NewRecorder()
	runner.Handler().ServeHTTP(metrics, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body := metrics.Body.String()
	for _, want := range []string{
		`purplepanther_runner_scan_requests_total{scanner="betterleaks",outcome="complete"} 1`,
		`purplepanther_runner_scan_duration_seconds_count{scanner="betterleaks"} 1`,
		`purplepanther_runner_verify_requests_total{status="passed"} 1`,
		`purplepanther_runner_active_scans 0`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics missing %q:\n%s", want, body)
		}
	}
}
