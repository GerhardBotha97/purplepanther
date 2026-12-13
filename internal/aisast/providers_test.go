package aisast

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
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
	for _, provider := range []string{ProviderOpenAI, ProviderAnthropic, ProviderOpenRouter, ProviderOllama, ProviderOpenCode, ProviderCustom} {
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
	if ProviderRequiresKey(ProviderOllama) {
		t.Fatal("ollama should not require a key")
	}
}
