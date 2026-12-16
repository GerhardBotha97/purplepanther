package config

import (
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
