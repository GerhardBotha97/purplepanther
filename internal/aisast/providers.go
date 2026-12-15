package aisast

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"
)

// Supported provider identifiers. Every non-Anthropic provider is expected to
// expose an OpenAI-compatible chat-completions API. Anthropic uses its native
// Messages API.
const (
	ProviderOpenAI     = "openai"
	ProviderAnthropic  = "anthropic"
	ProviderOpenRouter = "openrouter"
	ProviderOllama     = "ollama"
	ProviderOpenCode   = "opencode"
	ProviderOpenCodeGo = "opencode-go"
	ProviderGoogle     = "google"
	ProviderDeepSeek   = "deepseek"
	ProviderGroq       = "groq"
	ProviderMistral    = "mistral"
	ProviderXAI        = "xai"
	ProviderTogether   = "together"
	ProviderLMStudio   = "lmstudio"
	ProviderVLLM       = "vllm"
	ProviderCustom     = "custom"
)

var providerProtocols = map[string]string{
	ProviderOpenAI:     "openai",
	ProviderAnthropic:  "anthropic",
	ProviderOpenRouter: "openai",
	ProviderOllama:     "openai",
	ProviderOpenCode:   "openai",
	ProviderOpenCodeGo: "openai",
	ProviderGoogle:     "openai",
	ProviderDeepSeek:   "openai",
	ProviderGroq:       "openai",
	ProviderMistral:    "openai",
	ProviderXAI:        "openai",
	ProviderTogether:   "openai",
	ProviderLMStudio:   "openai",
	ProviderVLLM:       "openai",
	ProviderCustom:     "openai",
}

var providerKeyRequired = map[string]bool{
	ProviderOpenAI:     true,
	ProviderAnthropic:  true,
	ProviderOpenRouter: true,
	ProviderOpenCode:   true,
	ProviderOpenCodeGo: true,
	ProviderGoogle:     true,
	ProviderDeepSeek:   true,
	ProviderGroq:       true,
	ProviderMistral:    true,
	ProviderXAI:        true,
	ProviderTogether:   true,
	ProviderOllama:     false,
	ProviderLMStudio:   false,
	ProviderVLLM:       false,
	ProviderCustom:     false,
}

// NormalizeProvider returns a known provider id, defaulting to OpenAI.
func NormalizeProvider(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "" {
		return ProviderOpenAI
	}
	return value
}

// ProviderValid reports whether the provider id is supported.
func ProviderValid(value string) bool {
	_, ok := providerProtocols[NormalizeProvider(value)]
	return ok
}

// ProviderProtocol describes the wire API used by a provider.
func ProviderProtocol(value string) string {
	if protocol, ok := providerProtocols[NormalizeProvider(value)]; ok {
		return protocol
	}
	return "openai"
}

// ProviderRequiresKey reports whether the provider normally needs an API key.
func ProviderRequiresKey(value string) bool {
	return providerKeyRequired[NormalizeProvider(value)]
}

// ModelInfo is one model advertised by a provider.
type ModelInfo struct {
	ID   string `json:"id"`
	Name string `json:"name,omitempty"`
}

// NewProvider builds the adapter for a provider. Unknown provider ids fall back
// to the OpenAI-compatible adapter so custom gateways keep working.
func NewProvider(provider, baseURL, apiKey, model string, timeout time.Duration) (Provider, error) {
	normalized := NormalizeProvider(provider)
	switch ProviderProtocol(normalized) {
	case "anthropic":
		return NewAnthropicProvider(baseURL, apiKey, model, timeout), nil
	default:
		p := NewOpenAIProvider(baseURL, apiKey, model, timeout)
		if normalized == ProviderOpenCodeGo {
			p.SessionID = newOpenCodeSessionID()
		}
		return p, nil
	}
}

// ListModels asks a provider for its model catalog. This is used by the
// settings console to turn model selection into a searchable list instead of a
// free-form identifier.
func ListModels(ctx context.Context, provider, baseURL, apiKey string, timeout time.Duration) ([]ModelInfo, error) {
	provider = NormalizeProvider(provider)
	baseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if baseURL == "" {
		return nil, fmt.Errorf("base URL is required")
	}
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	client := &http.Client{Timeout: timeout}
	if ProviderProtocol(provider) == "anthropic" {
		return listAnthropicModels(ctx, client, baseURL, apiKey)
	}
	return listOpenAIModels(ctx, client, baseURL, apiKey)
}

func listOpenAIModels(ctx context.Context, client *http.Client, baseURL, apiKey string) ([]ModelInfo, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/models", nil)
	if err != nil {
		return nil, fmt.Errorf("create model list request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-Title", "PurplePanther")
	if apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+apiKey)
	}
	data, err := doModelListRequest(client, req)
	if err != nil {
		return nil, err
	}
	var decoded struct {
		Data []struct {
			ID          string `json:"id"`
			Name        string `json:"name"`
			DisplayName string `json:"display_name"`
		} `json:"data"`
		Models []struct {
			ID          string `json:"id"`
			Name        string `json:"name"`
			DisplayName string `json:"display_name"`
		} `json:"models"`
	}
	if err := json.Unmarshal(data, &decoded); err != nil {
		return nil, fmt.Errorf("decode model list: %w", err)
	}
	out := make([]ModelInfo, 0, len(decoded.Data)+len(decoded.Models))
	for _, item := range decoded.Data {
		out = append(out, ModelInfo{ID: item.ID, Name: firstNonEmpty(item.Name, item.DisplayName)})
	}
	for _, item := range decoded.Models {
		out = append(out, ModelInfo{ID: item.ID, Name: firstNonEmpty(item.Name, item.DisplayName)})
	}
	return normalizeModelList(out), nil
}

func listAnthropicModels(ctx context.Context, client *http.Client, baseURL, apiKey string) ([]ModelInfo, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, anthropicBaseURL(baseURL)+"/models?limit=1000", nil)
	if err != nil {
		return nil, fmt.Errorf("create model list request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("anthropic-version", anthropicAPIVersion)
	if apiKey != "" {
		req.Header.Set("x-api-key", apiKey)
	}
	data, err := doModelListRequest(client, req)
	if err != nil {
		return nil, err
	}
	var decoded struct {
		Data []struct {
			ID          string `json:"id"`
			DisplayName string `json:"display_name"`
		} `json:"data"`
	}
	if err := json.Unmarshal(data, &decoded); err != nil {
		return nil, fmt.Errorf("decode model list: %w", err)
	}
	out := make([]ModelInfo, 0, len(decoded.Data))
	for _, item := range decoded.Data {
		out = append(out, ModelInfo{ID: item.ID, Name: item.DisplayName})
	}
	return normalizeModelList(out), nil
}

func doModelListRequest(client *http.Client, req *http.Request) ([]byte, error) {
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("list models: %w", err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
	if err != nil {
		return nil, fmt.Errorf("read model list: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("provider returned %s: %s", resp.Status, truncate(string(data), 500))
	}
	return data, nil
}

func normalizeModelList(models []ModelInfo) []ModelInfo {
	seen := make(map[string]bool, len(models))
	out := make([]ModelInfo, 0, len(models))
	for _, model := range models {
		model.ID = strings.TrimSpace(model.ID)
		if model.ID == "" || seen[model.ID] {
			continue
		}
		seen[model.ID] = true
		model.Name = strings.TrimSpace(model.Name)
		out = append(out, model)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	if len(out) > 1000 {
		out = out[:1000]
	}
	return out
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}

func anthropicBaseURL(baseURL string) string {
	baseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if strings.HasSuffix(baseURL, "/v1") {
		return baseURL
	}
	return baseURL + "/v1"
}
