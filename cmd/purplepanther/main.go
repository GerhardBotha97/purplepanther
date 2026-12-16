package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/purplepanther/purplepanther/internal/aisast"
	"github.com/purplepanther/purplepanther/internal/api"
	"github.com/purplepanther/purplepanther/internal/auth"
	"github.com/purplepanther/purplepanther/internal/config"
	"github.com/purplepanther/purplepanther/internal/github"
	"github.com/purplepanther/purplepanther/internal/notify"
	"github.com/purplepanther/purplepanther/internal/runner"
	"github.com/purplepanther/purplepanther/internal/scanapi"
	"github.com/purplepanther/purplepanther/internal/scanner"
	"github.com/purplepanther/purplepanther/internal/scanner/betterleaks"
	scanremote "github.com/purplepanther/purplepanther/internal/scanner/remote"
	"github.com/purplepanther/purplepanther/internal/secret"
	"github.com/purplepanther/purplepanther/internal/store"
	"github.com/purplepanther/purplepanther/internal/verify"
	"github.com/purplepanther/purplepanther/internal/version"
	"github.com/purplepanther/purplepanther/internal/worker"
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	if err := run(log); err != nil {
		log.Error("purplepanther failed", "error", err)
		os.Exit(1)
	}
}

func run(log *slog.Logger) error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}

	args := os.Args[1:]
	if len(args) == 0 {
		args = []string{"serve"}
	}

	switch args[0] {
	case "serve":
		return serve(cfg, log)
	case "worker":
		return runWorker(cfg, log)
	case "runner":
		return runRunner(cfg, log)
	case "migrate":
		return runMigrate(cfg)
	case "rotate-keys":
		return runRotateKeys(cfg, log)
	case "eval-ai-sast":
		return runEvalAI(args[1:], cfg)
	case "version":
		fmt.Println(version.String())
		return nil
	case "help", "-h", "--help":
		usage()
		return nil
	default:
		return fmt.Errorf("unknown command %q (try purplepanther help)", args[0])
	}
}

func serve(cfg config.Config, log *slog.Logger) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	st, err := openStore(ctx, cfg)
	if err != nil {
		return err
	}
	defer st.Close()

	if cfg.AutoMigrate {
		if err := st.Migrate(ctx); err != nil {
			return err
		}
	}
	gh, err := githubClient(cfg)
	if err != nil {
		return err
	}
	devRole, ok := auth.ParseRole(cfg.DevRole)
	if !ok {
		devRole = auth.RoleAdmin
	}
	authManager := auth.NewManager(st, cfg.DevAuth, devRole)
	box, err := loadSecretBox(cfg)
	if err != nil {
		log.Warn("secret encryption unavailable; model API keys cannot be stored", "error", err)
		box = nil
	}
	if cfg.BootstrapToken != "" || cfg.BootstrapAdminPass != "" {
		orgID, err := st.DefaultOrganizationID(ctx)
		if err != nil {
			return err
		}
		if cfg.BootstrapToken != "" {
			if err := st.EnsureBootstrapToken(ctx, orgID, "bootstrap", auth.HashToken(cfg.BootstrapToken)); err != nil {
				return err
			}
		}
		if cfg.BootstrapAdminPass != "" {
			if err := auth.ValidatePassword(cfg.BootstrapAdminPass); err != nil {
				return fmt.Errorf("PURPLEPANTHER_BOOTSTRAP_ADMIN_PASSWORD: %w", err)
			}
			hash, err := auth.HashPassword(cfg.BootstrapAdminPass)
			if err != nil {
				return err
			}
			if err := st.EnsureBootstrapAdmin(ctx, orgID, cfg.BootstrapAdminUser, cfg.BootstrapAdminName, hash); err != nil {
				return err
			}
		}
	}

	srv := &http.Server{
		Addr:              cfg.Addr,
		Handler:           api.New(cfg, st, log, gh, authManager, box).Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}

	errCh := make(chan error, 1)
	go func() {
		log.Info("server listening", "addr", cfg.Addr)
		errCh <- srv.ListenAndServe()
	}()

	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			return fmt.Errorf("shutdown server: %w", err)
		}
		return nil
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}

func runWorker(cfg config.Config, log *slog.Logger) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	st, err := openStore(ctx, cfg)
	if err != nil {
		return err
	}
	defer st.Close()

	gh, err := githubClient(cfg)
	if err != nil {
		return err
	}
	box, err := loadSecretBox(cfg)
	if err != nil {
		log.Warn("secret encryption unavailable; model API keys cannot be decrypted", "error", err)
		box = nil
	}
	scannerURL := cfg.ScannerRunnerURL
	if scannerURL == "" {
		scannerURL = cfg.RunnerURL
	}
	scannerToken := cfg.ScannerRunnerToken
	if scannerToken == "" {
		scannerToken = cfg.RunnerToken
	}
	clientTLS, err := buildRunnerClientTLSConfig(cfg)
	if err != nil {
		return err
	}
	var scanClient *scanremote.Client
	if cfg.SecretsMode == "runner" || cfg.SyftMode == "runner" || cfg.OSVScannerMode == "runner" {
		if scannerURL == "" {
			return errors.New("scanner runner URL is required when secrets, Syft, or OSV-Scanner mode is runner")
		}
		if scannerToken == "" {
			log.Warn("scanner runner URL is configured without a runner token")
		}
		scanTimeout := 10 * time.Minute
		if cfg.RunnerScanTimeout+2*time.Minute > scanTimeout {
			scanTimeout = cfg.RunnerScanTimeout + 2*time.Minute
		}
		scanClient = scanremote.NewClient(scannerURL, scannerToken, scanTimeout)
		scanClient.HTTP = newRunnerHTTPClient(clientTLS, scanTimeout)
	}

	secretsAdapter := scanner.Adapter(betterleaks.New(cfg.BetterleaksBinary))
	if cfg.SecretsMode == "runner" {
		secretsAdapter = scanremote.NewSecretsAdapter(scanClient)
	}
	opts := worker.Options{
		SecretBox:             box,
		GitHub:                gh,
		Secrets:               secretsAdapter,
		SecretsMode:           cfg.SecretsMode,
		SyftBinary:            cfg.SyftBinary,
		SyftMode:              cfg.SyftMode,
		OSVScannerMode:        cfg.OSVScannerMode,
		OSVScannerBinary:      cfg.OSVScannerBinary,
		OSVScannerTimeout:     cfg.OSVScannerTimeout,
		OSVDatabaseDir:        cfg.OSVDatabaseDir,
		OSVDatabaseURL:        cfg.OSVDatabaseURL,
		OSVDatabaseEcosystems: cfg.OSVDatabaseEcosystems,
		OSVDatabaseTimeout:    cfg.OSVDatabaseTimeout,
		ScanRunner:            scanClient,
		WorkspaceDir:          cfg.WorkspaceDir,
		CheckName:             cfg.GitHubCheckName,
		AICheckName:           cfg.GitHubAICheckName,
		VerificationCheckName: cfg.GitHubVerificationCheckName,
		PublicURL:             cfg.PublicURL,
		Notifier: notify.New(notify.Config{
			WebhookURL: cfg.NotifyWebhookURL,
			SlackURL:   cfg.NotifySlackURL,
			SMTPHost:   cfg.SMTPHost,
			SMTPPort:   cfg.SMTPPort,
			SMTPUser:   cfg.SMTPUsername,
			SMTPPass:   cfg.SMTPPassword,
			SMTPFrom:   cfg.SMTPFrom,
			SMTPTo:     cfg.SMTPTo,
		}),
	}
	log.Info("worker scanner modes configured",
		"secrets_mode", cfg.SecretsMode,
		"syft_mode", cfg.SyftMode,
		"osv_scanner_mode", cfg.OSVScannerMode,
		"scanner_runner_configured", scanClient != nil,
	)
	if cfg.RunnerURL != "" {
		if cfg.RunnerToken == "" {
			log.Warn("verification runner URL is configured without PURPLEPANTHER_RUNNER_TOKEN")
		}
		verifier := verify.NewClient(cfg.RunnerURL, cfg.RunnerToken, 10*time.Minute)
		verifier.HTTP = newRunnerHTTPClient(clientTLS, 10*time.Minute)
		opts.Verifier = verifier
	}
	if cfg.AIEnabled() {
		provider, err := aisast.NewProvider(cfg.AIProvider, cfg.AIBaseURL, cfg.AIAPIKey, cfg.AIModel, cfg.AITimeout)
		if err != nil {
			return err
		}
		analyzer := aisast.NewAnalyzer(provider, aisast.ProviderConfig{Name: aisast.NormalizeProvider(cfg.AIProvider), Model: cfg.AIModel})
		analyzer.Tools = true
		analyzer.Verify = true
		opts.AI = analyzer
	}
	return worker.Run(ctx, cfg, st, log, opts)
}

func runRunner(cfg config.Config, log *slog.Logger) error {
	if cfg.RunnerToken == "" {
		return errors.New("PURPLEPANTHER_RUNNER_TOKEN is required to start the runner")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	serverTLS, mtls, err := buildRunnerServerTLSConfig(cfg)
	if err != nil {
		return err
	}
	role := runner.NormalizeRole(cfg.RunnerRole)
	r := runner.New(runner.Options{
		Token:  cfg.RunnerToken,
		Role:   role,
		Logger: log,
		Images: map[string]string{
			"python": cfg.RunnerImagePython,
			"node":   cfg.RunnerImageNode,
			"go":     cfg.RunnerImageGo,
			"rust":   cfg.RunnerImageRust,
		},
		CommandTimeout: cfg.RunnerCommandTimeout,
		Concurrency:    cfg.RunnerConcurrency,
		RequireDigest:  cfg.RunnerRequireDigest,
		ScannerImages: map[string]string{
			scanapi.ScannerBetterleaks: cfg.RunnerScannerImageBetterleaks,
			scanapi.ScannerSyft:        cfg.RunnerScannerImageSyft,
			scanapi.ScannerOSV:         cfg.RunnerScannerImageOSV,
		},
		ScannerTimeouts: map[string]time.Duration{
			scanapi.ScannerBetterleaks: cfg.RunnerBetterleaksTimeout,
			scanapi.ScannerSyft:        cfg.RunnerSyftTimeout,
			scanapi.ScannerOSV:         cfg.RunnerOSVTimeout,
		},
		ScannerOSVDBVolume: cfg.RunnerOSVDBVolume,
		ScanConcurrency:    cfg.RunnerScanConcurrency,
		ScanTimeout:        cfg.RunnerScanTimeout,
		MaxScanOutputBytes: cfg.RunnerScanMaxOutputBytes,
	})
	reapCtx, cancelReap := context.WithTimeout(ctx, 2*time.Minute)
	if removed, err := r.ReapOrphans(reapCtx); err != nil {
		log.Warn("startup orphan cleanup incomplete", "removed", removed, "error", err)
	} else if removed > 0 {
		log.Info("startup orphan cleanup complete", "removed", removed)
	}
	cancelReap()
	go runRunnerReaper(ctx, r, cfg.RunnerReapInterval, log)

	srv := &http.Server{
		Addr:              cfg.RunnerAddr,
		Handler:           r.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Minute,
		WriteTimeout:      10 * time.Minute,
		IdleTimeout:       2 * time.Minute,
		TLSConfig:         serverTLS,
	}
	errCh := make(chan error, 1)
	go func() {
		log.Info("runner listening", "addr", cfg.RunnerAddr, "role", role, "tls", serverTLS != nil, "mtls", mtls)
		if serverTLS != nil {
			errCh <- srv.ListenAndServeTLS("", "")
			return
		}
		errCh <- srv.ListenAndServe()
	}()
	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), cfg.RunnerShutdownTimeout)
		shutdownErr := srv.Shutdown(shutdownCtx)
		cancel()
		if shutdownErr != nil {
			cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 60*time.Second)
			removed, cleanupErr := r.CleanupActive(cleanupCtx)
			cleanupCancel()
			if cleanupErr != nil {
				log.Warn("forced runner cleanup incomplete", "removed", removed, "error", cleanupErr)
			} else if removed > 0 {
				log.Info("forced runner cleanup complete", "removed", removed)
			}
			return fmt.Errorf("shutdown runner: %w", shutdownErr)
		}
		return nil
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}

func runRunnerReaper(ctx context.Context, r *runner.Runner, interval time.Duration, log *slog.Logger) {
	if interval <= 0 {
		interval = 10 * time.Minute
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			reapCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
			removed, err := r.ReapOrphans(reapCtx)
			cancel()
			if err != nil {
				log.Warn("runner orphan cleanup incomplete", "removed", removed, "error", err)
			} else if removed > 0 {
				log.Info("runner orphan cleanup complete", "removed", removed)
			}
		}
	}
}

func loadSecretBox(cfg config.Config) (*secret.Box, error) {
	if cfg.EncryptionKey != "" {
		return secret.NewFromBase64(cfg.EncryptionKey)
	}
	return secret.LoadOrCreate(cfg.EncryptionKeyFile)
}

func githubClient(cfg config.Config) (*github.Client, error) {
	if !cfg.GitHubEnabled() {
		return nil, nil
	}
	return github.New(cfg.GitHubAppID, cfg.GitHubPrivateKey, cfg.GitHubAPIURL)
}

func runRotateKeys(cfg config.Config, log *slog.Logger) error {
	oldValue := os.Getenv("PURPLEPANTHER_OLD_ENCRYPTION_KEY")
	if oldValue == "" {
		return errors.New("PURPLEPANTHER_OLD_ENCRYPTION_KEY is required")
	}
	oldBox, err := secret.NewFromBase64(oldValue)
	if err != nil {
		return fmt.Errorf("old encryption key: %w", err)
	}
	newBox, err := loadSecretBox(cfg)
	if err != nil {
		return fmt.Errorf("new encryption key: %w", err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	st, err := openStore(ctx, cfg)
	if err != nil {
		return err
	}
	defer st.Close()
	records, err := st.ListModelAPIKeys(ctx)
	if err != nil {
		return err
	}
	rotated := 0
	for _, record := range records {
		plain, err := oldBox.Decrypt(record.APIKeyCiphertext)
		if err != nil {
			return fmt.Errorf("decrypt model key for organization %s: %w", record.OrganizationID, err)
		}
		next, err := newBox.Encrypt(plain)
		if err != nil {
			return fmt.Errorf("encrypt model key for organization %s: %w", record.OrganizationID, err)
		}
		if err := st.UpdateModelAPIKeyCiphertext(ctx, record.OrganizationID, next); err != nil {
			return err
		}
		rotated++
	}
	log.Info("model provider keys re-encrypted", "rotated", rotated)
	return nil
}

func runMigrate(cfg config.Config) error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	st, err := store.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer st.Close()
	return st.Migrate(ctx)
}

func openStore(ctx context.Context, cfg config.Config) (*store.Store, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return store.Open(ctx, cfg.DatabaseURL)
}

func usage() {
	fmt.Fprint(os.Stderr, `PurplePanther

Usage:
  purplepanther serve            Run the API and console
  purplepanther worker           Run the PostgreSQL job worker
  purplepanther runner           Run the self-hosted verification/scanner runner
  purplepanther migrate          Apply embedded migrations
  purplepanther rotate-keys      Re-encrypt stored model keys with a new encryption key
  purplepanther eval-ai-sast     Run the AI SAST evaluation corpus
  purplepanther version          Print the version

Environment:
  PURPLEPANTHER_DATABASE_URL     PostgreSQL connection string
  PURPLEPANTHER_ADDR             HTTP listen address (default :8080)
  PURPLEPANTHER_WEB_DIR          Console build directory (default web/dist)
  PURPLEPANTHER_AUTO_MIGRATE     Apply migrations at server startup
  PURPLEPANTHER_AI_BASE_URL      OpenAI-compatible base URL (for example http://model:8000/v1)
  PURPLEPANTHER_AI_API_KEY       Optional model API key
  PURPLEPANTHER_AI_MODEL         Model identifier

  PURPLEPANTHER_GITHUB_APP_ID             GitHub App ID
  PURPLEPANTHER_GITHUB_PRIVATE_KEY        GitHub App PEM private key
  PURPLEPANTHER_GITHUB_PRIVATE_KEY_FILE   Path to the GitHub App PEM private key
  PURPLEPANTHER_GITHUB_WEBHOOK_SECRET     GitHub webhook HMAC secret
  PURPLEPANTHER_GITHUB_API_URL            GitHub API base URL
  PURPLEPANTHER_WORKSPACE_DIR             Worker checkout directory
  PURPLEPANTHER_BETTERLEAKS_BINARY        Betterleaks binary path (local development mode)
  PURPLEPANTHER_SECRETS_MODE              local or runner
  PURPLEPANTHER_SYFT_MODE                 local, runner, or disabled
  PURPLEPANTHER_RUNNER_URL                Verification runner URL
  PURPLEPANTHER_SCANNER_RUNNER_URL        Scanner runner URL (defaults to RUNNER_URL)
  PURPLEPANTHER_RUNNER_TOKEN              Runner bearer token
  PURPLEPANTHER_RUNNER_ROLE               verify, scan, or all (default all)
  PURPLEPANTHER_RUNNER_IMAGE_BETTERLEAKS  Betterleaks scanner container image
  PURPLEPANTHER_RUNNER_IMAGE_SYFT         Syft scanner container image
  PURPLEPANTHER_RUNNER_REQUIRE_DIGEST     Require scanner/verification images by digest
`)
}
