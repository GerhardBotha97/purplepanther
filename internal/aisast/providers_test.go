package aisast

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestListOpenAIModels(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/models" {
			t.Errorf("unexpected path: %s", r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer key" {
			t.Errorf("unexpected authorization: %q", r.Header.Get("Authorization"))
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": []map[string]string{
				{"id": "model-b"},
				{"id": "model-a", "name": "Model A"},
			},
		})
	}))
	defer server.Close()

	models, err := ListModels(context.Background(), ProviderOpenRouter, server.URL+"/v1", "key", 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(models) != 2 || models[0].ID != "model-a" || models[0].Name != "Model A" || models[1].ID != "model-b" {
		t.Fatalf("unexpected models: %+v", models)
	}
}

func TestListAnthropicModels(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/models" {
			t.Errorf("unexpected path: %s", r.URL.Path)
		}
		if r.Header.Get("x-api-key") != "key" {
			t.Errorf("missing x-api-key")
		}
		if r.Header.Get("anthropic-version") == "" {
			t.Errorf("missing anthropic-version")
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": []map[string]string{
				{"id": "claude-b", "display_name": "Claude B"},
				{"id": "claude-a", "display_name": "Claude A"},
			},
		})
	}))
	defer server.Close()

	models, err := ListModels(context.Background(), ProviderAnthropic, server.URL+"/v1", "key", 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(models) != 2 || models[0].ID != "claude-a" || models[0].Name != "Claude A" {
		t.Fatalf("unexpected models: %+v", models)
	}
}

func TestProviderCatalog(t *testing.T) {
	for _, provider := range []string{ProviderOpenAI, ProviderAnthropic, ProviderOpenRouter, ProviderOllama, ProviderOpenCode, ProviderOpenCodeGo, ProviderCustom} {
		if !ProviderValid(provider) {
			t.Errorf("provider %q is not valid", provider)
		}
	}
	if ProviderProtocol(ProviderAnthropic) != "anthropic" {
		t.Fatal("anthropic should use the anthropic protocol")
	}
	if ProviderProtocol(ProviderOpenRouter) != "openai" {
		t.Fatal("openrouter should use the openai protocol")
	}
	if ProviderProtocol(ProviderOpenCodeGo) != "openai" {
		t.Fatal("opencode-go should use the openai protocol")
	}
	if !ProviderRequiresKey(ProviderOpenCodeGo) {
		t.Fatal("opencode-go should require a key")
	}
	if ProviderRequiresKey(ProviderOllama) {
		t.Fatal("ollama should not require a key")
	}
}

func TestOpenCodeGoHeaders(t *testing.T) {
	var gotUserAgent, gotSession string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUserAgent = r.Header.Get("User-Agent")
		gotSession = r.Header.Get("x-opencode-session")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{"message": map[string]string{"content": "ok"}}},
			"usage":   map[string]int{"prompt_tokens": 1, "completion_tokens": 1},
		})
	}))
	defer server.Close()
	provider, err := NewProvider(ProviderOpenCodeGo, server.URL, "key", "deepseek-v4.1-flash", 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := provider.Complete(context.Background(), Prompt{System: "s", User: "u"}); err != nil {
		t.Fatal(err)
	}
	if gotUserAgent != "purplepanther/1.0" {
		t.Fatalf("unexpected user agent: %q", gotUserAgent)
	}
	if !strings.HasPrefix(gotSession, "ses_") {
		t.Fatalf("missing OpenCode Go session header: %q", gotSession)
	}
}
