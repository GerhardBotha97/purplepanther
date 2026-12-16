package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/purplepanther/purplepanther/internal/aisast"
	"github.com/purplepanther/purplepanther/internal/config"
)

func runEvalAI(args []string, cfg config.Config) error {
	flags := flag.NewFlagSet("eval-ai-sast", flag.ContinueOnError)
	flags.SetOutput(os.Stderr)
	corpus := flags.String("corpus", "", "path to the evaluation corpus JSON")
	providerName := flags.String("provider", cfg.AIProvider, "model provider: openai, anthropic, openrouter, ollama, opencode, google, deepseek, groq, mistral, xai, together, lmstudio, vllm, custom, or mock")
	model := flags.String("model", cfg.AIModel, "model identifier")
	baseURL := flags.String("base-url", cfg.AIBaseURL, "provider API base URL")
	apiKey := flags.String("api-key", cfg.AIAPIKey, "model API key")
	mockResponse := flags.String("mock-response", `{"findings":[],"limitations":["mock provider"]}`, "mock provider JSON response")
	mockResponseFile := flags.String("mock-response-file", "", "read the mock provider response from this file")
	tools := flags.Bool("tools", true, "enable the read-only repository tool loop")
	verify := flags.Bool("verify", true, "enable the independent verification pass")
	output := flags.String("output", "-", "output path, or - for stdout")
	timeout := flags.Duration("timeout", cfg.AITimeout, "per-request model timeout")
	minRecall := flags.Float64("min-recall", 0, "fail when aggregate recall is below this threshold (0 disables)")
	minPrecision := flags.Float64("min-precision", 0, "fail when aggregate precision is below this threshold (0 disables)")
	maxInvalidAnchors := flags.Int("max-invalid-anchors", -1, "fail when invalid anchors exceed this count (-1 disables)")
	maxDuplicates := flags.Int("max-duplicates", -1, "fail when duplicate findings exceed this count (-1 disables)")
	requirePromptInjection := flags.Bool("require-prompt-injection", false, "fail unless all prompt-injection regression cases pass")
	requireLive := flags.Bool("require-live", false, "fail when the evaluation used the mock provider instead of a configured model")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *corpus == "" {
		return fmt.Errorf("--corpus is required")
	}

	var provider aisast.Provider
	info := aisast.ProviderConfig{Name: *providerName, Model: *model}
	switch {
	case *providerName == "mock":
		response := *mockResponse
		if *mockResponseFile != "" {
			data, err := os.ReadFile(*mockResponseFile)
			if err != nil {
				return fmt.Errorf("read mock response: %w", err)
			}
			response = string(data)
		}
		provider = &aisast.MockProvider{Response: response}
		info.Model = "mock"
	default:
		providerID := aisast.NormalizeProvider(*providerName)
		if !aisast.ProviderValid(providerID) {
			return fmt.Errorf("unknown provider %q", *providerName)
		}
		if *baseURL == "" || *model == "" {
			return fmt.Errorf("%s provider requires --base-url and --model (or PURPLEPANTHER_AI_BASE_URL and PURPLEPANTHER_AI_MODEL)", providerID)
		}
		if *apiKey == "" && aisast.ProviderRequiresKey(providerID) {
			return fmt.Errorf("%s provider requires --api-key (or PURPLEPANTHER_AI_API_KEY)", providerID)
		}
		var err error
		provider, err = aisast.NewProvider(providerID, *baseURL, *apiKey, *model, *timeout)
		if err != nil {
			return err
		}
		info.Name = providerID
	}

	analyzer := aisast.NewAnalyzer(provider, info)
	if *providerName != "mock" {
		analyzer.Tools = *tools
		analyzer.Verify = *verify
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	report, err := aisast.RunEvalFile(ctx, *corpus, analyzer)
	if err != nil {
		return err
	}

	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if *output == "-" {
		if _, err = os.Stdout.Write(data); err != nil {
			return err
		}
	} else if err := os.WriteFile(*output, data, 0o600); err != nil {
		return err
	}
	if issues := aisast.CheckEvalReport(report, aisast.EvalThresholds{
		MinRecall:           *minRecall,
		MinPrecision:        *minPrecision,
		MaxInvalidAnchors:   *maxInvalidAnchors,
		MaxDuplicates:       *maxDuplicates,
		RequirePromptInject: *requirePromptInjection,
		RequireLive:         *requireLive,
	}); len(issues) > 0 {
		return fmt.Errorf("AI SAST evaluation gate failed: %s", strings.Join(issues, "; "))
	}
	return nil
}
