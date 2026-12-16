package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func clearConfigEnv(t *testing.T) {
	t.Helper()
	for _, key := range []string{
		"PURPLEPANTHER_RUNNER_ROLE",
		"PURPLEPANTHER_RUNNER_URL",
		"PURPLEPANTHER_SCANNER_RUNNER_URL",
		"PURPLEPANTHER_SCANNER_RUNNER_TOKEN",
		"PURPLEPANTHER_SECRETS_MODE",
		"PURPLEPANTHER_SYFT_MODE",
		"PURPLEPANTHER_RUNNER_SCAN_CONCURRENCY",
		"PURPLEPANTHER_RUNNER_SCAN_TIMEOUT",
		"PURPLEPANTHER_RUNNER_BETTERLEAKS_TIMEOUT",
		"PURPLEPANTHER_RUNNER_SYFT_TIMEOUT",
		"PURPLEPANTHER_RUNNER_SCAN_MAX_OUTPUT_BYTES",
		"PURPLEPANTHER_RUNNER_IMAGE_BETTERLEAKS",
		"PURPLEPANTHER_RUNNER_IMAGE_SYFT",
		"PURPLEPANTHER_RUNNER_REQUIRE_DIGEST",
		"PURPLEPANTHER_RUNNER_CONCURRENCY",
		"PURPLEPANTHER_RUNNER_COMMAND_TIMEOUT",
		"PURPLEPANTHER_RUNNER_TOKEN",
		"PURPLEPANTHER_RUNNER_TOKEN_FILE",
		"PURPLEPANTHER_SCANNER_RUNNER_TOKEN",
		"PURPLEPANTHER_SCANNER_RUNNER_TOKEN_FILE",
		"PURPLEPANTHER_RUNNER_SHUTDOWN_TIMEOUT",
		"PURPLEPANTHER_RUNNER_REAP_INTERVAL",
		"PURPLEPANTHER_RUNNER_TLS_CERT_FILE",
		"PURPLEPANTHER_RUNNER_TLS_KEY_FILE",
		"PURPLEPANTHER_RUNNER_TLS_CLIENT_CA_FILE",
		"PURPLEPANTHER_RUNNER_CLIENT_CA_FILE",
		"PURPLEPANTHER_RUNNER_CLIENT_CERT_FILE",
		"PURPLEPANTHER_RUNNER_CLIENT_KEY_FILE",
	} {
		t.Setenv(key, "")
	}
}

func TestLoadDefaultsToLocalWithoutRunnerURL(t *testing.T) {
	clearConfigEnv(t)
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.RunnerRole != "all" {
		t.Fatalf("RunnerRole = %q", cfg.RunnerRole)
	}
	if cfg.SecretsMode != "local" || cfg.SyftMode != "local" {
		t.Fatalf("modes = %q/%q, want local/local", cfg.SecretsMode, cfg.SyftMode)
	}
	if cfg.RunnerScanConcurrency != 1 || cfg.RunnerScanTimeout != 2*time.Minute {
		t.Fatalf("unexpected scan defaults: concurrency=%d timeout=%s", cfg.RunnerScanConcurrency, cfg.RunnerScanTimeout)
	}
	if cfg.RunnerBetterleaksTimeout != 2*time.Minute || cfg.RunnerSyftTimeout != 2*time.Minute {
		t.Fatalf("per-scanner timeouts did not inherit scan timeout: %s/%s", cfg.RunnerBetterleaksTimeout, cfg.RunnerSyftTimeout)
	}
	if cfg.RunnerScannerImageBetterleaks == "" || cfg.RunnerScannerImageSyft == "" {
		t.Fatal("scanner image defaults are empty")
	}
}

func TestLoadRunnerDefaultsAndExplicitSwitches(t *testing.T) {
	clearConfigEnv(t)
	t.Setenv("PURPLEPANTHER_SCANNER_RUNNER_URL", "http://scanner-runner:8090")
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.SecretsMode != "runner" || cfg.SyftMode != "runner" {
		t.Fatalf("runner URL should default modes to runner: %q/%q", cfg.SecretsMode, cfg.SyftMode)
	}

	clearConfigEnv(t)
	t.Setenv("PURPLEPANTHER_RUNNER_ROLE", "SCAN")
	t.Setenv("PURPLEPANTHER_RUNNER_URL", "http://runner:8090")
	t.Setenv("PURPLEPANTHER_SECRETS_MODE", "local")
	t.Setenv("PURPLEPANTHER_SYFT_MODE", "disabled")
	t.Setenv("PURPLEPANTHER_RUNNER_SCAN_CONCURRENCY", "3")
	t.Setenv("PURPLEPANTHER_RUNNER_SCAN_TIMEOUT", "90s")
	t.Setenv("PURPLEPANTHER_RUNNER_BETTERLEAKS_TIMEOUT", "45s")
	t.Setenv("PURPLEPANTHER_RUNNER_REQUIRE_DIGEST", "true")
	cfg, err = Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.RunnerRole != "scan" || cfg.SecretsMode != "local" || cfg.SyftMode != "disabled" {
		t.Fatalf("unexpected explicit config: %+v", cfg)
	}
	if cfg.RunnerScanConcurrency != 3 || cfg.RunnerScanTimeout != 90*time.Second || cfg.RunnerBetterleaksTimeout != 45*time.Second || cfg.RunnerSyftTimeout != 90*time.Second {
		t.Fatalf("unexpected scan timing config: %+v", cfg)
	}
	if !cfg.RunnerRequireDigest {
		t.Fatal("require digest not loaded")
	}
}

func TestLoadRunnerLifecycleTLSAndTokenFiles(t *testing.T) {
	clearConfigEnv(t)
	dir := t.TempDir()
	runnerToken := dir + "/runner-token"
	scannerToken := dir + "/scanner-token"
	if err := os.WriteFile(runnerToken, []byte("runner-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(scannerToken, []byte("scanner-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PURPLEPANTHER_RUNNER_TOKEN_FILE", runnerToken)
	t.Setenv("PURPLEPANTHER_SCANNER_RUNNER_TOKEN_FILE", scannerToken)
	t.Setenv("PURPLEPANTHER_RUNNER_SHUTDOWN_TIMEOUT", "3m")
	t.Setenv("PURPLEPANTHER_RUNNER_REAP_INTERVAL", "30s")
	t.Setenv("PURPLEPANTHER_RUNNER_TLS_CERT_FILE", "/run/secrets/server.crt")
	t.Setenv("PURPLEPANTHER_RUNNER_TLS_KEY_FILE", "/run/secrets/server.key")
	t.Setenv("PURPLEPANTHER_RUNNER_TLS_CLIENT_CA_FILE", "/run/secrets/ca.crt")
	t.Setenv("PURPLEPANTHER_RUNNER_CLIENT_CA_FILE", "/run/secrets/ca.crt")
	t.Setenv("PURPLEPANTHER_RUNNER_CLIENT_CERT_FILE", "/run/secrets/client.crt")
	t.Setenv("PURPLEPANTHER_RUNNER_CLIENT_KEY_FILE", "/run/secrets/client.key")
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.RunnerToken != "runner-secret" || cfg.ScannerRunnerToken != "scanner-secret" {
		t.Fatalf("token files not loaded: %q/%q", cfg.RunnerToken, cfg.ScannerRunnerToken)
	}
	if cfg.RunnerShutdownTimeout != 3*time.Minute || cfg.RunnerReapInterval != 30*time.Second {
		t.Fatalf("lifecycle durations = %s/%s", cfg.RunnerShutdownTimeout, cfg.RunnerReapInterval)
	}
	if cfg.RunnerTLSCertFile != "/run/secrets/server.crt" || cfg.RunnerTLSKeyFile != "/run/secrets/server.key" || cfg.RunnerTLSClientCAFile != "/run/secrets/ca.crt" {
		t.Fatalf("server TLS config not loaded: %+v", cfg)
	}
	if cfg.RunnerClientCAFile != "/run/secrets/ca.crt" || cfg.RunnerClientCertFile != "/run/secrets/client.crt" || cfg.RunnerClientKeyFile != "/run/secrets/client.key" {
		t.Fatalf("client TLS config not loaded: %+v", cfg)
	}
}

func TestLoadRejectsEmptyOrMissingTokenFile(t *testing.T) {
	clearConfigEnv(t)
	t.Setenv("PURPLEPANTHER_RUNNER_TOKEN_FILE", filepath.Join(t.TempDir(), "missing"))
	if _, err := Load(); err == nil {
		t.Fatal("missing token file should fail")
	}
	dir := t.TempDir()
	empty := filepath.Join(dir, "empty")
	if err := os.WriteFile(empty, []byte(" \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	clearConfigEnv(t)
	t.Setenv("PURPLEPANTHER_RUNNER_TOKEN_FILE", empty)
	if _, err := Load(); err == nil {
		t.Fatal("empty token file should fail")
	}
}

func TestLoadRejectsInvalidRunnerConfig(t *testing.T) {
	cases := []struct {
		key   string
		value string
	}{
		{"PURPLEPANTHER_RUNNER_ROLE", "build"},
		{"PURPLEPANTHER_SECRETS_MODE", "docker"},
		{"PURPLEPANTHER_SYFT_MODE", "remote"},
		{"PURPLEPANTHER_RUNNER_SCAN_TIMEOUT", "soon"},
		{"PURPLEPANTHER_RUNNER_SCAN_MAX_OUTPUT_BYTES", "0"},
	}
	for _, tc := range cases {
		t.Run(tc.key, func(t *testing.T) {
			clearConfigEnv(t)
			t.Setenv(tc.key, tc.value)
			if _, err := Load(); err == nil {
				t.Fatalf("expected %s=%q to be rejected", tc.key, tc.value)
			}
		})
	}
}
