package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Config is the process configuration shared by the server, worker, and CLI.
type Config struct {
	Addr               string
	DatabaseURL        string
	WebDir             string
	AutoMigrate        bool
	DevMode            bool
	DevCORS            string
	DevAuth            bool
	DevRole            string
	BootstrapToken     string
	BootstrapAdminUser string
	BootstrapAdminPass string
	BootstrapAdminName string
	Enforce            bool

	WorkerPollInterval    time.Duration
	WorkerLease           time.Duration
	WorkerID              string
	ScheduledScanInterval time.Duration
	ScheduledScanLimit    int
	HistoryScanDepth      int
	WorkspaceDir          string
	DemoRoot              string
	DataDir               string
	EncryptionKey         string
	EncryptionKeyFile     string

	AIBaseURL         string
	AIAPIKey          string
	AIModel           string
	AIProvider        string
	AITimeout         time.Duration
	AICostInputPer1M  float64
	AICostOutputPer1M float64

	GitHubAppID                 int64
	GitHubPrivateKey            string
	GitHubWebhookSecret         string
	GitHubAPIURL                string
	GitHubCheckName             string
	GitHubAICheckName           string
	GitHubVerificationCheckName string
	PublicURL                   string
	BetterleaksBinary           string
	SecretHMACKey               string
	SecretsMode                 string
	SyftMode                    string
	OSVScannerMode              string
	OSVScannerBinary            string
	OSVScannerTimeout           time.Duration
	OSVDatabaseDir              string
	OSVDatabaseURL              string
	OSVDatabaseEcosystems       string
	OSVDatabaseTimeout          time.Duration

	NotifyWebhookURL string
	NotifySlackURL   string
	SMTPHost         string
	SMTPPort         int
	SMTPUsername     string
	SMTPPassword     string
	SMTPFrom         string
	SMTPTo           string

	RetentionDays      int
	AuditRetentionDays int

	RunnerAddr                    string
	RunnerRole                    string
	RunnerToken                   string
	RunnerTokenFile               string
	RunnerURL                     string
	RunnerImagePython             string
	RunnerImageNode               string
	RunnerImageGo                 string
	RunnerImageRust               string
	RunnerCommandTimeout          time.Duration
	RunnerConcurrency             int
	RunnerRequireDigest           bool
	RunnerScanConcurrency         int
	RunnerScanTimeout             time.Duration
	RunnerBetterleaksTimeout      time.Duration
	RunnerSyftTimeout             time.Duration
	RunnerScanMaxOutputBytes      int
	RunnerScannerImageBetterleaks string
	RunnerScannerImageSyft        string
	RunnerScannerImageOSV         string
	RunnerOSVDBVolume             string
	RunnerOSVTimeout              time.Duration
	RunnerShutdownTimeout         time.Duration
	RunnerReapInterval            time.Duration
	RunnerTLSCertFile             string
	RunnerTLSKeyFile              string
	RunnerTLSClientCAFile         string
	RunnerClientCAFile            string
	RunnerClientCertFile          string
	RunnerClientKeyFile           string
	ScannerRunnerURL              string
	ScannerRunnerToken            string
	ScannerRunnerTokenFile        string
	OSVBaseURL                    string
	SyftBinary                    string
}

// Load reads configuration from the environment and applies local-development
// defaults. Secrets have no defaults.
func Load() (Config, error) {
	cfg := Config{
		Addr:               env("PURPLEPANTHER_ADDR", ":8080"),
		DatabaseURL:        env("PURPLEPANTHER_DATABASE_URL", "postgres://purplepanther:purplepanther@localhost:5432/purplepanther?sslmode=disable"),
		WebDir:             env("PURPLEPANTHER_WEB_DIR", "web/dist"),
		AutoMigrate:        envBool("PURPLEPANTHER_AUTO_MIGRATE", false),
		DevMode:            envBool("PURPLEPANTHER_DEV_MODE", false),
		DevCORS:            env("PURPLEPANTHER_DEV_CORS_ORIGIN", ""),
		DevAuth:            envBool("PURPLEPANTHER_DEV_AUTH", false),
		DevRole:            env("PURPLEPANTHER_DEV_ROLE", "admin"),
		BootstrapToken:     env("PURPLEPANTHER_BOOTSTRAP_TOKEN", ""),
		BootstrapAdminUser: env("PURPLEPANTHER_BOOTSTRAP_ADMIN_USERNAME", "admin"),
		BootstrapAdminPass: env("PURPLEPANTHER_BOOTSTRAP_ADMIN_PASSWORD", ""),
		BootstrapAdminName: env("PURPLEPANTHER_BOOTSTRAP_ADMIN_NAME", "Administrator"),
		Enforce:            envBool("PURPLEPANTHER_ENFORCE", false),
		WorkerID:           env("PURPLEPANTHER_WORKER_ID", ""),
		WorkspaceDir:       env("PURPLEPANTHER_WORKSPACE_DIR", "./.purplepanther/workspaces"),
		DemoRoot:           env("PURPLEPANTHER_DEMO_ROOT", "./demo"),
		DataDir:            env("PURPLEPANTHER_DATA_DIR", "./.purplepanther"),
		EncryptionKey:      env("PURPLEPANTHER_ENCRYPTION_KEY", ""),
		EncryptionKeyFile:  env("PURPLEPANTHER_ENCRYPTION_KEY_FILE", ""),
		AIBaseURL:          env("PURPLEPANTHER_AI_BASE_URL", ""),
		AIAPIKey:           env("PURPLEPANTHER_AI_API_KEY", ""),
		AIModel:            env("PURPLEPANTHER_AI_MODEL", ""),
		AIProvider:         env("PURPLEPANTHER_AI_PROVIDER", "openai"),

		GitHubWebhookSecret:           env("PURPLEPANTHER_GITHUB_WEBHOOK_SECRET", ""),
		GitHubAPIURL:                  env("PURPLEPANTHER_GITHUB_API_URL", "https://api.github.com"),
		GitHubCheckName:               env("PURPLEPANTHER_GITHUB_CHECK_NAME", "PurplePanther Security"),
		GitHubAICheckName:             env("PURPLEPANTHER_GITHUB_AI_CHECK_NAME", "PurplePanther AI SAST"),
		GitHubVerificationCheckName:   env("PURPLEPANTHER_GITHUB_VERIFICATION_CHECK_NAME", "PurplePanther Verification"),
		PublicURL:                     env("PURPLEPANTHER_PUBLIC_URL", "http://localhost:8080"),
		BetterleaksBinary:             env("PURPLEPANTHER_BETTERLEAKS_BINARY", "betterleaks"),
		SecretHMACKey:                 env("PURPLEPANTHER_SECRET_HMAC_KEY", ""),
		SecretsMode:                   env("PURPLEPANTHER_SECRETS_MODE", ""),
		SyftMode:                      env("PURPLEPANTHER_SYFT_MODE", ""),
		OSVScannerMode:                env("PURPLEPANTHER_OSV_SCANNER_MODE", ""),
		OSVScannerBinary:              env("PURPLEPANTHER_OSV_SCANNER_BINARY", "osv-scanner"),
		OSVDatabaseDir:                env("PURPLEPANTHER_OSV_DB_DIR", ""),
		OSVDatabaseURL:                env("PURPLEPANTHER_OSV_DB_URL", "https://osv-vulnerabilities.storage.googleapis.com"),
		OSVDatabaseEcosystems:         env("PURPLEPANTHER_OSV_DB_ECOSYSTEMS", ""),
		NotifyWebhookURL:              env("PURPLEPANTHER_NOTIFY_WEBHOOK_URL", ""),
		NotifySlackURL:                env("PURPLEPANTHER_NOTIFY_SLACK_WEBHOOK_URL", ""),
		SMTPHost:                      env("PURPLEPANTHER_SMTP_HOST", ""),
		SMTPUsername:                  env("PURPLEPANTHER_SMTP_USERNAME", ""),
		SMTPPassword:                  env("PURPLEPANTHER_SMTP_PASSWORD", ""),
		SMTPFrom:                      env("PURPLEPANTHER_SMTP_FROM", ""),
		SMTPTo:                        env("PURPLEPANTHER_SMTP_TO", ""),
		RunnerAddr:                    env("PURPLEPANTHER_RUNNER_ADDR", ":8090"),
		RunnerRole:                    env("PURPLEPANTHER_RUNNER_ROLE", "all"),
		RunnerToken:                   env("PURPLEPANTHER_RUNNER_TOKEN", ""),
		RunnerTokenFile:               env("PURPLEPANTHER_RUNNER_TOKEN_FILE", ""),
		RunnerURL:                     env("PURPLEPANTHER_RUNNER_URL", ""),
		RunnerImagePython:             env("PURPLEPANTHER_RUNNER_IMAGE_PYTHON", "python:3-alpine"),
		RunnerImageNode:               env("PURPLEPANTHER_RUNNER_IMAGE_NODE", "node:24-bookworm-slim"),
		RunnerImageGo:                 env("PURPLEPANTHER_RUNNER_IMAGE_GO", "golang:1.27-alpine"),
		RunnerImageRust:               env("PURPLEPANTHER_RUNNER_IMAGE_RUST", "rust:1-alpine"),
		RunnerRequireDigest:           envBool("PURPLEPANTHER_RUNNER_REQUIRE_DIGEST", false),
		RunnerScannerImageBetterleaks: env("PURPLEPANTHER_RUNNER_IMAGE_BETTERLEAKS", "purplepanther-scanner-betterleaks:local"),
		RunnerScannerImageSyft:        env("PURPLEPANTHER_RUNNER_IMAGE_SYFT", "purplepanther-scanner-syft:local"),
		RunnerScannerImageOSV:         env("PURPLEPANTHER_RUNNER_IMAGE_OSV", "purplepanther-scanner-osv:v2.7.1-local"),
		RunnerOSVDBVolume:             env("PURPLEPANTHER_RUNNER_OSV_DB_VOLUME", ""),
		RunnerTLSCertFile:             env("PURPLEPANTHER_RUNNER_TLS_CERT_FILE", ""),
		RunnerTLSKeyFile:              env("PURPLEPANTHER_RUNNER_TLS_KEY_FILE", ""),
		RunnerTLSClientCAFile:         env("PURPLEPANTHER_RUNNER_TLS_CLIENT_CA_FILE", ""),
		RunnerClientCAFile:            env("PURPLEPANTHER_RUNNER_CLIENT_CA_FILE", ""),
		RunnerClientCertFile:          env("PURPLEPANTHER_RUNNER_CLIENT_CERT_FILE", ""),
		RunnerClientKeyFile:           env("PURPLEPANTHER_RUNNER_CLIENT_KEY_FILE", ""),
		ScannerRunnerURL:              env("PURPLEPANTHER_SCANNER_RUNNER_URL", ""),
		ScannerRunnerToken:            env("PURPLEPANTHER_SCANNER_RUNNER_TOKEN", ""),
		ScannerRunnerTokenFile:        env("PURPLEPANTHER_SCANNER_RUNNER_TOKEN_FILE", ""),
		OSVBaseURL:                    env("PURPLEPANTHER_OSV_BASE_URL", "https://api.osv.dev"),
		SyftBinary:                    env("PURPLEPANTHER_SYFT_BINARY", "syft"),
	}

	var err error
	if cfg.WorkerPollInterval, err = envDuration("PURPLEPANTHER_WORKER_POLL_INTERVAL", time.Second); err != nil {
		return Config{}, err
	}
	if cfg.WorkerLease, err = envDuration("PURPLEPANTHER_WORKER_LEASE", 5*time.Minute); err != nil {
		return Config{}, err
	}
	if raw := strings.TrimSpace(os.Getenv("PURPLEPANTHER_SCHEDULED_SCAN_INTERVAL")); raw != "" && raw != "0" && raw != "0s" {
		if cfg.ScheduledScanInterval, err = envDuration("PURPLEPANTHER_SCHEDULED_SCAN_INTERVAL", 0); err != nil {
			return Config{}, err
		}
	}
	if cfg.ScheduledScanLimit, err = envInt("PURPLEPANTHER_SCHEDULED_SCAN_LIMIT", 100); err != nil {
		return Config{}, err
	}
	if cfg.ScheduledScanLimit > 1000 {
		return Config{}, fmt.Errorf("PURPLEPANTHER_SCHEDULED_SCAN_LIMIT must be at most 1000")
	}
	if cfg.HistoryScanDepth, err = envInt("PURPLEPANTHER_HISTORY_SCAN_DEPTH", 0); err != nil {
		return Config{}, err
	}
	if cfg.HistoryScanDepth > 5000 {
		return Config{}, fmt.Errorf("PURPLEPANTHER_HISTORY_SCAN_DEPTH must be at most 5000")
	}
	if cfg.AITimeout, err = envDuration("PURPLEPANTHER_AI_TIMEOUT", 2*time.Minute); err != nil {
		return Config{}, err
	}
	if cfg.RunnerCommandTimeout, err = envDuration("PURPLEPANTHER_RUNNER_COMMAND_TIMEOUT", 2*time.Minute); err != nil {
		return Config{}, err
	}
	if cfg.RunnerConcurrency, err = envInt("PURPLEPANTHER_RUNNER_CONCURRENCY", 1); err != nil {
		return Config{}, err
	}
	if cfg.RunnerScanConcurrency, err = envInt("PURPLEPANTHER_RUNNER_SCAN_CONCURRENCY", 1); err != nil {
		return Config{}, err
	}
	if cfg.RunnerScanTimeout, err = envDuration("PURPLEPANTHER_RUNNER_SCAN_TIMEOUT", 2*time.Minute); err != nil {
		return Config{}, err
	}
	if cfg.RunnerBetterleaksTimeout, err = envDuration("PURPLEPANTHER_RUNNER_BETTERLEAKS_TIMEOUT", cfg.RunnerScanTimeout); err != nil {
		return Config{}, err
	}
	if cfg.RunnerSyftTimeout, err = envDuration("PURPLEPANTHER_RUNNER_SYFT_TIMEOUT", cfg.RunnerScanTimeout); err != nil {
		return Config{}, err
	}
	if cfg.RunnerOSVTimeout, err = envDuration("PURPLEPANTHER_RUNNER_OSV_TIMEOUT", cfg.RunnerScanTimeout); err != nil {
		return Config{}, err
	}
	if cfg.OSVScannerTimeout, err = envDuration("PURPLEPANTHER_OSV_SCANNER_TIMEOUT", 2*time.Minute); err != nil {
		return Config{}, err
	}
	if cfg.OSVDatabaseTimeout, err = envDuration("PURPLEPANTHER_OSV_DB_TIMEOUT", 10*time.Minute); err != nil {
		return Config{}, err
	}
	if cfg.RunnerScanMaxOutputBytes, err = envInt("PURPLEPANTHER_RUNNER_SCAN_MAX_OUTPUT_BYTES", 32<<20); err != nil {
		return Config{}, err
	}
	if cfg.RunnerScanMaxOutputBytes <= 0 {
		return Config{}, fmt.Errorf("PURPLEPANTHER_RUNNER_SCAN_MAX_OUTPUT_BYTES must be positive")
	}
	if cfg.RunnerShutdownTimeout, err = envDuration("PURPLEPANTHER_RUNNER_SHUTDOWN_TIMEOUT", 5*time.Minute); err != nil {
		return Config{}, err
	}
	if cfg.RunnerReapInterval, err = envDuration("PURPLEPANTHER_RUNNER_REAP_INTERVAL", 10*time.Minute); err != nil {
		return Config{}, err
	}
	if cfg.AICostInputPer1M, err = envFloat("PURPLEPANTHER_AI_COST_INPUT_PER_1M", 0); err != nil {
		return Config{}, err
	}
	if cfg.AICostOutputPer1M, err = envFloat("PURPLEPANTHER_AI_COST_OUTPUT_PER_1M", 0); err != nil {
		return Config{}, err
	}
	if err := normalizeConfigEnums(&cfg); err != nil {
		return Config{}, err
	}

	if raw := os.Getenv("PURPLEPANTHER_GITHUB_APP_ID"); raw != "" {
		cfg.GitHubAppID, err = strconv.ParseInt(raw, 10, 64)
		if err != nil {
			return Config{}, fmt.Errorf("parse PURPLEPANTHER_GITHUB_APP_ID: %w", err)
		}
	}
	if raw := os.Getenv("PURPLEPANTHER_SMTP_PORT"); raw != "" {
		cfg.SMTPPort, err = strconv.Atoi(raw)
		if err != nil {
			return Config{}, fmt.Errorf("parse PURPLEPANTHER_SMTP_PORT: %w", err)
		}
	}
	if cfg.RetentionDays, err = envInt("PURPLEPANTHER_RETENTION_DAYS", 90); err != nil {
		return Config{}, err
	}
	if cfg.AuditRetentionDays, err = envInt("PURPLEPANTHER_AUDIT_RETENTION_DAYS", 365); err != nil {
		return Config{}, err
	}
	if cfg.EncryptionKeyFile == "" {
		cfg.EncryptionKeyFile = filepath.Join(cfg.DataDir, "master.key")
	}
	if path := os.Getenv("PURPLEPANTHER_GITHUB_PRIVATE_KEY_FILE"); path != "" {
		key, err := os.ReadFile(path)
		if err != nil {
			return Config{}, fmt.Errorf("read PURPLEPANTHER_GITHUB_PRIVATE_KEY_FILE: %w", err)
		}
		cfg.GitHubPrivateKey = string(key)
	} else {
		cfg.GitHubPrivateKey = os.Getenv("PURPLEPANTHER_GITHUB_PRIVATE_KEY")
	}
	if cfg.RunnerToken, err = loadSecretFile("PURPLEPANTHER_RUNNER_TOKEN_FILE", cfg.RunnerToken, cfg.RunnerTokenFile); err != nil {
		return Config{}, err
	}
	if cfg.ScannerRunnerToken, err = loadSecretFile("PURPLEPANTHER_SCANNER_RUNNER_TOKEN_FILE", cfg.ScannerRunnerToken, cfg.ScannerRunnerTokenFile); err != nil {
		return Config{}, err
	}

	return cfg, nil
}

func loadSecretFile(name, value, path string) (string, error) {
	if value != "" || path == "" {
		return value, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read %s: %w", name, err)
	}
	secret := strings.TrimSpace(string(data))
	if secret == "" {
		return "", fmt.Errorf("%s file is empty", name)
	}
	return secret, nil
}

// AIEnabled reports whether an operator has configured an AI endpoint.
func (c Config) AIEnabled() bool {
	return c.AIBaseURL != "" && c.AIModel != ""
}

// GitHubEnabled reports whether an operator has configured the GitHub App.
func (c Config) GitHubEnabled() bool {
	return c.GitHubAppID != 0 && c.GitHubPrivateKey != "" && c.GitHubWebhookSecret != ""
}

// LinkSigningKey returns the HMAC key used for signed one-click remediation
// links. It prefers the dedicated secret key and falls back to the shared
// GitHub webhook secret so the server and worker always agree.
func (c Config) LinkSigningKey() string {
	if c.SecretHMACKey != "" {
		return c.SecretHMACKey
	}
	return c.GitHubWebhookSecret
}

func normalizeConfigEnums(cfg *Config) error {
	cfg.RunnerRole = strings.ToLower(strings.TrimSpace(cfg.RunnerRole))
	if cfg.RunnerRole == "" {
		cfg.RunnerRole = "all"
	}
	switch cfg.RunnerRole {
	case "verify", "scan", "all":
	default:
		return fmt.Errorf("PURPLEPANTHER_RUNNER_ROLE must be verify, scan, or all")
	}
	runnerConfigured := cfg.RunnerURL != "" || cfg.ScannerRunnerURL != ""

	cfg.SecretsMode = strings.ToLower(strings.TrimSpace(cfg.SecretsMode))
	if cfg.SecretsMode == "" {
		if runnerConfigured {
			cfg.SecretsMode = "runner"
		} else {
			cfg.SecretsMode = "local"
		}
	}
	switch cfg.SecretsMode {
	case "local", "runner":
	default:
		return fmt.Errorf("PURPLEPANTHER_SECRETS_MODE must be local or runner")
	}

	cfg.SyftMode = strings.ToLower(strings.TrimSpace(cfg.SyftMode))
	if cfg.SyftMode == "" {
		if runnerConfigured {
			cfg.SyftMode = "runner"
		} else {
			cfg.SyftMode = "local"
		}
	}
	switch cfg.SyftMode {
	case "local", "runner", "disabled":
	default:
		return fmt.Errorf("PURPLEPANTHER_SYFT_MODE must be local, runner, or disabled")
	}

	cfg.OSVScannerMode = strings.ToLower(strings.TrimSpace(cfg.OSVScannerMode))
	if cfg.OSVScannerMode == "" {
		cfg.OSVScannerMode = "disabled"
	}
	switch cfg.OSVScannerMode {
	case "local", "runner", "disabled":
	default:
		return fmt.Errorf("PURPLEPANTHER_OSV_SCANNER_MODE must be local, runner, or disabled")
	}
	return nil
}

func env(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}

func envBool(key string, fallback bool) bool {
	value := os.Getenv(key)
	if value == "" {
		return fallback
	}
	parsed, err := strconv.ParseBool(value)
	if err != nil {
		return fallback
	}
	return parsed
}

func envInt(key string, fallback int) (int, error) {
	value := os.Getenv(key)
	if value == "" {
		return fallback, nil
	}
	parsed, err := strconv.Atoi(value)
	if err != nil {
		return 0, fmt.Errorf("parse %s: %w", key, err)
	}
	if parsed < 0 {
		return 0, fmt.Errorf("%s must be non-negative", key)
	}
	return parsed, nil
}

func envFloat(key string, fallback float64) (float64, error) {
	value := os.Getenv(key)
	if value == "" {
		return fallback, nil
	}
	parsed, err := strconv.ParseFloat(value, 64)
	if err != nil {
		return 0, fmt.Errorf("parse %s: %w", key, err)
	}
	return parsed, nil
}

func envDuration(key string, fallback time.Duration) (time.Duration, error) {
	value := os.Getenv(key)
	if value == "" {
		return fallback, nil
	}
	parsed, err := time.ParseDuration(value)
	if err != nil {
		return 0, fmt.Errorf("parse %s: %w", key, err)
	}
	if parsed <= 0 {
		return 0, fmt.Errorf("%s must be positive", key)
	}
	return parsed, nil
}
