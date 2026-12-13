package aisast

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

const anthropicAPIVersion = "2023-06-01"

// AnthropicProvider talks to the native Anthropic Messages API. It supports
// both single-pass completions and the read-only tool loop.
type AnthropicProvider struct {
	BaseURL    string
	APIKey     string
	Model      string
	MaxTokens  int
	APIVersion string
	Client     *http.Client
}

// NewAnthropicProvider constructs a native Anthropic Messages provider.
func NewAnthropicProvider(baseURL, apiKey, model string, timeout time.Duration) *AnthropicProvider {
	if timeout <= 0 {
		timeout = 2 * time.Minute
	}
	return &AnthropicProvider{
		BaseURL:    strings.TrimRight(baseURL, "/"),
		APIKey:     apiKey,
		Model:      model,
		MaxTokens:  4096,
		APIVersion: anthropicAPIVersion,
		Client:     &http.Client{Timeout: timeout},
	}
}

// Complete sends one system/user prompt and returns the assistant text.
func (p *AnthropicProvider) Complete(ctx context.Context, prompt Prompt) (Completion, error) {
	result, err := p.complete(ctx, []Message{
		{Role: "system", Content: prompt.System},
		{Role: "user", Content: prompt.User},
	}, nil)
	if err != nil {
		return Completion{}, err
	}
	return Completion{Content: result.Content, InputTokens: result.InputTokens, OutputTokens: result.OutputTokens}, nil
}

// CompleteWithTools sends a Messages request with tool definitions.
func (p *AnthropicProvider) CompleteWithTools(ctx context.Context, messages []Message, tools []Tool) (ToolCompletion, error) {
	return p.complete(ctx, messages, tools)
}

func (p *AnthropicProvider) complete(ctx context.Context, messages []Message, tools []Tool) (ToolCompletion, error) {
	if p.BaseURL == "" {
		return ToolCompletion{}, fmt.Errorf("AI base URL is not configured")
	}
	if p.Model == "" {
		return ToolCompletion{}, fmt.Errorf("AI model is not configured")
	}
	if p.Client == nil {
		p.Client = &http.Client{Timeout: 2 * time.Minute}
	}
	if p.MaxTokens <= 0 {
		p.MaxTokens = 4096
	}
	if p.APIVersion == "" {
		p.APIVersion = anthropicAPIVersion
	}

	system, converted := anthropicMessages(messages)
	body := map[string]any{
		"model":       p.Model,
		"temperature": 0,
		"max_tokens":  p.MaxTokens,
		"messages":    converted,
	}
	if strings.TrimSpace(system) != "" {
		body["system"] = system
	}
	if len(tools) > 0 {
		encodedTools := make([]map[string]any, 0, len(tools))
		for _, tool := range tools {
			encodedTools = append(encodedTools, map[string]any{
				"name":         tool.Name,
				"description":  tool.Description,
				"input_schema": tool.Parameters,
			})
		}
		body["tools"] = encodedTools
		body["tool_choice"] = map[string]string{"type": "auto"}
	}

	payload, err := json.Marshal(body)
	if err != nil {
		return ToolCompletion{}, fmt.Errorf("encode model request: %w", err)
	}
	endpoint := anthropicBaseURL(p.BaseURL) + "/messages"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return ToolCompletion{}, fmt.Errorf("create model request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("anthropic-version", p.APIVersion)
	if p.APIKey != "" {
		req.Header.Set("x-api-key", p.APIKey)
	}
	resp, err := p.Client.Do(req)
	if err != nil {
		return ToolCompletion{}, fmt.Errorf("model request: %w", err)
	}
	defer resp.Body.Close()

	data, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if err != nil {
		return ToolCompletion{}, fmt.Errorf("read model response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return ToolCompletion{}, fmt.Errorf("model returned %s: %s", resp.Status, truncate(string(data), 500))
	}

	var decoded struct {
		Content []struct {
			Type  string          `json:"type"`
			Text  string          `json:"text"`
			ID    string          `json:"id"`
			Name  string          `json:"name"`
			Input json.RawMessage `json:"input"`
		} `json:"content"`
		Usage struct {
			InputTokens  int `json:"input_tokens"`
			OutputTokens int `json:"output_tokens"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(data, &decoded); err != nil {
		return ToolCompletion{}, fmt.Errorf("decode model response: %w", err)
	}
	result := ToolCompletion{
		InputTokens:  decoded.Usage.InputTokens,
		OutputTokens: decoded.Usage.OutputTokens,
	}
	var textParts []string
	for _, block := range decoded.Content {
		switch block.Type {
		case "text":
			if strings.TrimSpace(block.Text) != "" {
				textParts = append(textParts, block.Text)
			}
		case "tool_use":
			arguments := block.Input
			if len(arguments) == 0 {
				arguments = json.RawMessage(`{}`)
			}
			result.ToolCalls = append(result.ToolCalls, ToolCall{
				ID:        block.ID,
				Name:      block.Name,
				Arguments: arguments,
			})
		}
	}
	result.Content = strings.Join(textParts, "\n")
	if strings.TrimSpace(result.Content) == "" && len(result.ToolCalls) == 0 {
		return ToolCompletion{}, fmt.Errorf("model returned no content or tool calls")
	}
	return result, nil
}

// anthropicMessages converts the neutral message list into Anthropic's
// top-level system prompt and content-block messages. Consecutive tool results
// are collapsed into one user message, as required by the Messages API.
func anthropicMessages(messages []Message) (string, []map[string]any) {
	var systemParts []string
	out := make([]map[string]any, 0, len(messages))
	for _, message := range messages {
		switch message.Role {
		case "system":
			if strings.TrimSpace(message.Content) != "" {
				systemParts = append(systemParts, message.Content)
			}
		case "assistant":
			blocks := make([]map[string]any, 0, 1+len(message.ToolCalls))
			if strings.TrimSpace(message.Content) != "" {
				blocks = append(blocks, map[string]any{"type": "text", "text": message.Content})
			}
			for _, call := range message.ToolCalls {
				input := any(map[string]any{})
				if len(call.Arguments) > 0 {
					if err := json.Unmarshal(call.Arguments, &input); err != nil {
						input = map[string]any{"raw": string(call.Arguments)}
					}
				}
				blocks = append(blocks, map[string]any{
					"type":  "tool_use",
					"id":    call.ID,
					"name":  call.Name,
					"input": input,
				})
			}
			if len(blocks) > 0 {
				out = append(out, map[string]any{"role": "assistant", "content": blocks})
			}
		case "tool":
			block := map[string]any{
				"type":        "tool_result",
				"tool_use_id": message.ToolCallID,
				"content":     message.Content,
			}
			if n := len(out); n > 0 && out[n-1]["role"] == "user" {
				if blocks, ok := out[n-1]["content"].([]map[string]any); ok && len(blocks) > 0 && blocks[0]["type"] == "tool_result" {
					out[n-1]["content"] = append(blocks, block)
					continue
				}
			}
			out = append(out, map[string]any{"role": "user", "content": []map[string]any{block}})
		default:
			if strings.TrimSpace(message.Content) == "" {
				continue
			}
			if n := len(out); n > 0 && out[n-1]["role"] == "user" {
				switch content := out[n-1]["content"].(type) {
				case string:
					out[n-1]["content"] = []map[string]any{
						{"type": "text", "text": content},
						{"type": "text", "text": message.Content},
					}
				case []map[string]any:
					out[n-1]["content"] = append(content, map[string]any{"type": "text", "text": message.Content})
				}
				continue
			}
			out = append(out, map[string]any{"role": "user", "content": message.Content})
		}
	}
	return strings.Join(systemParts, "\n\n"), out
}
