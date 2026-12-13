package aisast

import "context"

// MockProvider returns fixed responses and is used by tests and the mock
// evaluation mode. It never makes network requests.
type MockProvider struct {
	Response      string
	Responses     []string
	ToolResponses []ToolCompletion
	Err           error
	Calls         int
}

// Complete implements Provider.
func (m *MockProvider) Complete(_ context.Context, _ Prompt) (Completion, error) {
	m.Calls++
	if m.Err != nil {
		return Completion{}, m.Err
	}
	content := m.Response
	if len(m.Responses) > 0 {
		index := m.Calls - 1
		if index >= len(m.Responses) {
			index = len(m.Responses) - 1
		}
		content = m.Responses[index]
	}
	return Completion{Content: content}, nil
}

// CompleteWithTools implements ToolProvider.
func (m *MockProvider) CompleteWithTools(_ context.Context, _ []Message, _ []Tool) (ToolCompletion, error) {
	m.Calls++
	if m.Err != nil {
		return ToolCompletion{}, m.Err
	}
	if len(m.ToolResponses) > 0 {
		index := m.Calls - 1
		if index >= len(m.ToolResponses) {
			index = len(m.ToolResponses) - 1
		}
		return m.ToolResponses[index], nil
	}
	content := m.Response
	if len(m.Responses) > 0 {
		index := m.Calls - 1
		if index >= len(m.Responses) {
			index = len(m.Responses) - 1
		}
		content = m.Responses[index]
	}
	return ToolCompletion{Content: content}, nil
}
