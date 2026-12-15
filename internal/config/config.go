package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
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

	WorkerPollInterval time.Duration
	WorkerLease        time.Duration
	WorkerID           string
	WorkspaceDir       string
	DemoRoot           string
	DataDir            string
	EncryptionKey      string
	EncryptionKeyFile  string

	AIBaseURL         string
	AIAPIKey          string
	AIModel           string
	AIProvider        string
	AITimeout         time.Duration
	AICostInputPer1M  float64
	AICostOutputPer1M float64

	GitHubAppID         int64
	GitHubPrivateKey    string
	GitHubWebhookSecret string
	GitHubAPIURL        string
	GitHubCheckName     string
	GitHubAICheckName   string
	PublicURL           string
	BetterleaksBinary   string
	SecretHMACKey       string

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

	RunnerAddr           string
	RunnerToken          string
	RunnerURL            string
	RunnerImagePython    string
	RunnerImageNode      string
	RunnerImageGo        string
	RunnerImageRust      string
	RunnerCommandTimeout time.Duration
	RunnerConcurrency    int
	RunnerRequireDigest  bool
	OSVBaseURL           string
	SyftBinary           string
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

		GitHubWebhookSecret: env("PURPLEPANTHER_GITHUB_WEBHOOK_SECRET", ""),
		GitHubAPIURL:        env("PURPLEPANTHER_GITHUB_API_URL", "https://api.github.com"),
		GitHubCheckName:     env("PURPLEPANTHER_GITHUB_CHECK_NAME", "PurplePanther Security"),
		GitHubAICheckName:   env("PURPLEPANTHER_GITHUB_AI_CHECK_NAME", "PurplePanther AI SAST"),
		PublicURL:           env("PURPLEPANTHER_PUBLIC_URL", "http://localhost:8080"),
		BetterleaksBinary:   env("PURPLEPANTHER_BETTERLEAKS_BINARY", "betterleaks"),
		SecretHMACKey:       env("PURPLEPANTHER_SECRET_HMAC_KEY", ""),
		NotifyWebhookURL:    env("PURPLEPANTHER_NOTIFY_WEBHOOK_URL", ""),
		NotifySlackURL:      env("PURPLEPANTHER_NOTIFY_SLACK_WEBHOOK_URL", ""),
		SMTPHost:            env("PURPLEPANTHER_SMTP_HOST", ""),
		SMTPUsername:        env("PURPLEPANTHER_SMTP_USERNAME", ""),
		SMTPPassword:        env("PURPLEPANTHER_SMTP_PASSWORD", ""),
		SMTPFrom:            env("PURPLEPANTHER_SMTP_FROM", ""),
		SMTPTo:              env("PURPLEPANTHER_SMTP_TO", ""),
		RunnerAddr:          env("PURPLEPANTHER_RUNNER_ADDR", ":8090"),
		RunnerToken:         env("PURPLEPANTHER_RUNNER_TOKEN", ""),
		RunnerURL:           env("PURPLEPANTHER_RUNNER_URL", ""),
		RunnerImagePython:   env("PURPLEPANTHER_RUNNER_IMAGE_PYTHON", "python:3-alpine"),
		RunnerImageNode:     env("PURPLEPANTHER_RUNNER_IMAGE_NODE", "node:24-bookworm-slim"),
		RunnerImageGo:       env("PURPLEPANTHER_RUNNER_IMAGE_GO", "golang:1.27-alpine"),
		RunnerImageRust:     env("PURPLEPANTHER_RUNNER_IMAGE_RUST", "rust:1-alpine"),
		RunnerRequireDigest: envBool("PURPLEPANTHER_RUNNER_REQUIRE_DIGEST", false),
		OSVBaseURL:          env("PURPLEPANTHER_OSV_BASE_URL", "https://api.osv.dev"),
		SyftBinary:          env("PURPLEPANTHER_SYFT_BINARY", "syft"),
	}

	var err error
	if cfg.WorkerPollInterval, err = envDuration("PURPLEPANTHER_WORKER_POLL_INTERVAL", time.Second); err != nil {
		return Config{}, err
	}
	if cfg.WorkerLease, err = envDuration("PURPLEPANTHER_WORKER_LEASE", 5*time.Minute); err != nil {
		return Config{}, err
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
	if cfg.AICostInputPer1M, err = envFloat("PURPLEPANTHER_AI_COST_INPUT_PER_1M", 0); err != nil {
		return Config{}, err
	}
	if cfg.AICostOutputPer1M, err = envFloat("PURPLEPANTHER_AI_COST_OUTPUT_PER_1M", 0); err != nil {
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

	return cfg, nil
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
