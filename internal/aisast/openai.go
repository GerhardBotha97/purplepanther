package aisast

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// OpenAIProvider talks to an OpenAI-compatible chat-completions endpoint. The
// endpoint is operator-supplied; there is no default provider.
type OpenAIProvider struct {
	BaseURL   string
	APIKey    string
	Model     string
	MaxTokens int
	Client    *http.Client
	UserAgent string
	SessionID string
}

// NewOpenAIProvider constructs a provider with a bounded HTTP client.
func NewOpenAIProvider(baseURL, apiKey, model string, timeout time.Duration) *OpenAIProvider {
	if timeout <= 0 {
		timeout = 2 * time.Minute
	}
	return &OpenAIProvider{
		BaseURL:   strings.TrimRight(baseURL, "/"),
		APIKey:    apiKey,
		Model:     model,
		MaxTokens: 4096,
		Client:    &http.Client{Timeout: timeout},
		UserAgent: "purplepanther/1.0",
	}
}

func newOpenCodeSessionID() string {
	var buf [12]byte
	if _, err := rand.Read(buf[:]); err == nil {
		return "ses_" + hex.EncodeToString(buf[:])
	}
	return fmt.Sprintf("ses_%d", time.Now().UnixNano())
}

// Complete sends one system/user prompt and returns the assistant text.
func (p *OpenAIProvider) Complete(ctx context.Context, prompt Prompt) (Completion, error) {
	result, err := p.complete(ctx, []Message{
		{Role: "system", Content: prompt.System},
		{Role: "user", Content: prompt.User},
	}, nil)
	if err != nil {
		return Completion{}, err
	}
	return Completion{Content: result.Content, InputTokens: result.InputTokens, OutputTokens: result.OutputTokens}, nil
}

// CompleteWithTools sends a chat with read-only tool definitions.
func (p *OpenAIProvider) CompleteWithTools(ctx context.Context, messages []Message, tools []Tool) (ToolCompletion, error) {
	return p.complete(ctx, messages, tools)
}

func (p *OpenAIProvider) complete(ctx context.Context, messages []Message, tools []Tool) (ToolCompletion, error) {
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

	encodedMessages := make([]map[string]any, 0, len(messages))
	for _, message := range messages {
		item := map[string]any{"role": message.Role}
		if message.Content != "" {
			item["content"] = message.Content
		}
		if len(message.ToolCalls) > 0 {
			calls := make([]map[string]any, 0, len(message.ToolCalls))
			for _, call := range message.ToolCalls {
				calls = append(calls, map[string]any{
					"id":   call.ID,
					"type": "function",
					"function": map[string]string{
						"name":      call.Name,
						"arguments": string(call.Arguments),
					},
				})
			}
			item["tool_calls"] = calls
		}
		if message.ToolCallID != "" {
			item["tool_call_id"] = message.ToolCallID
		}
		if message.Name != "" {
			item["name"] = message.Name
		}
		encodedMessages = append(encodedMessages, item)
	}

	body := map[string]any{
		"model":       p.Model,
		"temperature": 0,
		"max_tokens":  p.MaxTokens,
		"messages":    encodedMessages,
	}
	if len(tools) > 0 {
		encodedTools := make([]map[string]any, 0, len(tools))
		for _, tool := range tools {
			encodedTools = append(encodedTools, map[string]any{
				"type": "function",
				"function": map[string]any{
					"name":        tool.Name,
					"description": tool.Description,
					"parameters":  tool.Parameters,
				},
			})
		}
		body["tools"] = encodedTools
		body["tool_choice"] = "auto"
	}

	payload, err := json.Marshal(body)
	if err != nil {
		return ToolCompletion{}, fmt.Errorf("encode model request: %w", err)
	}
	endpoint := p.BaseURL + "/chat/completions"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return ToolCompletion{}, fmt.Errorf("create model request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	userAgent := p.UserAgent
	if userAgent == "" {
		userAgent = "purplepanther/1.0"
	}
	req.Header.Set("User-Agent", userAgent)
	if p.SessionID != "" {
		req.Header.Set("x-opencode-session", p.SessionID)
	}
	if p.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+p.APIKey)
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
		Choices []struct {
			Message struct {
				Content   string `json:"content"`
				ToolCalls []struct {
					ID       string `json:"id"`
					Type     string `json:"type"`
					Function struct {
						Name      string `json:"name"`
						Arguments string `json:"arguments"`
					} `json:"function"`
				} `json:"tool_calls"`
			} `json:"message"`
		} `json:"choices"`
		Usage struct {
			PromptTokens     int `json:"prompt_tokens"`
			CompletionTokens int `json:"completion_tokens"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(data, &decoded); err != nil {
		return ToolCompletion{}, fmt.Errorf("decode model response: %w", err)
	}
	if len(decoded.Choices) == 0 {
		return ToolCompletion{}, fmt.Errorf("model returned no choices")
	}
	message := decoded.Choices[0].Message
	result := ToolCompletion{
		Content:      message.Content,
		InputTokens:  decoded.Usage.PromptTokens,
		OutputTokens: decoded.Usage.CompletionTokens,
	}
	for _, call := range message.ToolCalls {
		result.ToolCalls = append(result.ToolCalls, ToolCall{
			ID:        call.ID,
			Name:      call.Function.Name,
			Arguments: json.RawMessage(call.Function.Arguments),
		})
	}
	if strings.TrimSpace(result.Content) == "" && len(result.ToolCalls) == 0 {
		return ToolCompletion{}, fmt.Errorf("model returned no content or tool calls")
	}
	return result, nil
}

func truncate(value string, max int) string {
	if len(value) <= max {
		return value
	}
	return value[:max] + "..."
}
