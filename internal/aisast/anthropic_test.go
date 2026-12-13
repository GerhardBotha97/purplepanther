package aisast

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAnthropicComplete(t *testing.T) {
	var got struct {
		System   string `json:"system"`
		Model    string `json:"model"`
		Messages []struct {
			Role    string `json:"role"`
			Content any    `json:"content"`
		} `json:"messages"`
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/messages" {
			t.Errorf("unexpected path: %s", r.URL.Path)
		}
		if r.Header.Get("x-api-key") != "test-key" {
			t.Errorf("missing x-api-key")
		}
		if r.Header.Get("anthropic-version") == "" {
			t.Errorf("missing anthropic-version")
		}
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			t.Fatal(err)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"content":[{"type":"text","text":"{\"findings\":[]}"}],"usage":{"input_tokens":12,"output_tokens":4}}`))
	}))
	defer server.Close()

	provider := NewAnthropicProvider(server.URL+"/v1", "test-key", "claude-test", 0)
	completion, err := provider.Complete(context.Background(), Prompt{System: "system prompt", User: "user prompt"})
	if err != nil {
		t.Fatal(err)
	}
	if got.System != "system prompt" {
		t.Fatalf("unexpected system prompt: %q", got.System)
	}
	if got.Model != "claude-test" {
		t.Fatalf("unexpected model: %q", got.Model)
	}
	if len(got.Messages) != 1 || got.Messages[0].Role != "user" || got.Messages[0].Content != "user prompt" {
		t.Fatalf("unexpected messages: %+v", got.Messages)
	}
	if completion.Content != `{"findings":[]}` || completion.InputTokens != 12 || completion.OutputTokens != 4 {
		t.Fatalf("unexpected completion: %+v", completion)
	}
}

func TestAnthropicToolLoopMessages(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			System string `json:"system"`
			Tools  []struct {
				Name        string         `json:"name"`
				InputSchema map[string]any `json:"input_schema"`
			} `json:"tools"`
			Messages []struct {
				Role    string          `json:"role"`
				Content json.RawMessage `json:"content"`
			} `json:"messages"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		if body.System != "system" {
			t.Errorf("unexpected system: %q", body.System)
		}
		if len(body.Tools) != 1 || body.Tools[0].Name != "read_file" || body.Tools[0].InputSchema["type"] != "object" {
			t.Errorf("unexpected tools: %+v", body.Tools)
		}
		if len(body.Messages) != 3 {
			t.Fatalf("expected 3 messages, got %d: %s", len(body.Messages), body.Messages)
		}
		if !strings.Contains(string(body.Messages[1].Content), `"tool_use"`) {
			t.Errorf("missing tool_use block: %s", body.Messages[1].Content)
		}
		if !strings.Contains(string(body.Messages[2].Content), `"tool_result"`) {
			t.Errorf("missing tool_result block: %s", body.Messages[2].Content)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"content":[{"type":"text","text":"done"}],"usage":{"input_tokens":20,"output_tokens":2}}`))
	}))
	defer server.Close()

	provider := NewAnthropicProvider(server.URL+"/v1", "test-key", "claude-test", 0)
	completion, err := provider.CompleteWithTools(context.Background(), []Message{
		{Role: "system", Content: "system"},
		{Role: "user", Content: "inspect"},
		{Role: "assistant", Content: "", ToolCalls: []ToolCall{{ID: "call-1", Name: "read_file", Arguments: json.RawMessage(`{"path":"main.go"}`)}}},
		{Role: "tool", ToolCallID: "call-1", Content: "package main"},
	}, []Tool{{Name: "read_file", Description: "Read a file", Parameters: map[string]any{"type": "object", "properties": map[string]any{"path": map[string]string{"type": "string"}}}}})
	if err != nil {
		t.Fatal(err)
	}
	if completion.Content != "done" {
		t.Fatalf("unexpected content: %q", completion.Content)
	}
}

func TestAnthropicToolUseResponse(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"content":[{"type":"tool_use","id":"tool-1","name":"read_file","input":{"path":"main.go"}}],"usage":{"input_tokens":5,"output_tokens":1}}`))
	}))
	defer server.Close()

	provider := NewAnthropicProvider(server.URL+"/v1", "", "claude-test", 0)
	completion, err := provider.CompleteWithTools(context.Background(), []Message{{Role: "user", Content: "inspect"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(completion.ToolCalls) != 1 || completion.ToolCalls[0].ID != "tool-1" || completion.ToolCalls[0].Name != "read_file" {
		t.Fatalf("unexpected tool calls: %+v", completion.ToolCalls)
	}
}
