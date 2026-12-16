package aisast

import (
	"context"
	"encoding/json"
)

// Severity values used by normalized AI SAST findings.
const (
	SeverityCritical = "critical"
	SeverityHigh     = "high"
	SeverityMedium   = "medium"
	SeverityLow      = "low"
	SeverityUnknown  = "unknown"
)

// Review focus values understood by the prompt builder.
const (
	ReviewFocusSecurity = "security"
	ReviewFocusQuality  = "quality"
	ReviewFocusCustom   = "custom"
)

// Finding is the structured output requested from the model. Paths are relative
// to the repository root and line numbers are 1-based.
type Finding struct {
	Title          string   `json:"title"`
	Description    string   `json:"description"`
	CWE            string   `json:"cwe,omitempty"`
	Severity       string   `json:"severity"`
	Confidence     float64  `json:"confidence"`
	Path           string   `json:"path"`
	StartLine      int      `json:"start_line"`
	EndLine        int      `json:"end_line"`
	Evidence       string   `json:"evidence,omitempty"`
	Exploitability string   `json:"exploitability,omitempty"`
	Remediation    string   `json:"remediation,omitempty"`
	Tags           []string `json:"tags,omitempty"`
}

// Result is the complete output of one AI SAST analysis.
type Result struct {
	Findings       []Finding `json:"findings"`
	Limitations    []string  `json:"limitations,omitempty"`
	InvalidAnchors int       `json:"-"`
	Duplicates     int       `json:"-"`
	InputTokens    int       `json:"input_tokens,omitempty"`
	OutputTokens   int       `json:"output_tokens,omitempty"`
}

// Request describes one bounded analysis.
type Request struct {
	RepoRoot           string
	Revision           string
	Diff               string
	ReviewFocus        string
	ReviewInstructions string
	IgnoreInstructions string
	IgnoredPaths       []string
	MaxFiles           int
	MaxFileBytes       int
	MaxTotalBytes      int
}

// Prompt is a provider-neutral system/user prompt pair.
type Prompt struct {
	System string
	User   string
}

// Completion is one model response with token usage.
type Completion struct {
	Content      string
	InputTokens  int
	OutputTokens int
}

// Provider is the model adapter contract. Implementations must not receive
// repository credentials or publishing access.
type Provider interface {
	Complete(ctx context.Context, prompt Prompt) (Completion, error)
}

// Message is one chat message in a tool loop.
type Message struct {
	Role       string
	Content    string
	ToolCalls  []ToolCall
	ToolCallID string
	Name       string
}

// ToolCall is one model-requested tool invocation.
type ToolCall struct {
	ID        string
	Name      string
	Arguments json.RawMessage
}

// Tool is a read-only tool exposed to the model.
type Tool struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	Parameters  map[string]any `json:"parameters"`
}

// ToolCompletion is a model response that may contain tool calls.
type ToolCompletion struct {
	Content      string
	ToolCalls    []ToolCall
	InputTokens  int
	OutputTokens int
}

// ToolProvider is implemented by providers that support function calling.
type ToolProvider interface {
	CompleteWithTools(ctx context.Context, messages []Message, tools []Tool) (ToolCompletion, error)
}

// ProviderConfig identifies the model used for a run.
type ProviderConfig struct {
	Name  string
	Model string
}

// EvalCase is one evaluated repository revision and diff.
type EvalCase struct {
	ID           string            `json:"id"`
	Description  string            `json:"description,omitempty"`
	Repo         string            `json:"repo"`
	Diff         string            `json:"diff"`
	Injection    bool              `json:"injection,omitempty"`
	Expected     []ExpectedFinding `json:"expected"`
	Forbidden    []ExpectedFinding `json:"forbidden,omitempty"`
	MockResponse string            `json:"mock_response,omitempty"`
}

// ExpectedFinding is a labeled vulnerability in an evaluation case.
type ExpectedFinding struct {
	Path      string `json:"path"`
	CWE       string `json:"cwe"`
	StartLine int    `json:"start_line"`
}

// EvalCorpus is the versioned evaluation input.
type EvalCorpus struct {
	Cases []EvalCase `json:"cases"`
}

// EvalCaseResult records one case's comparison.
type EvalCaseResult struct {
	ID                    string   `json:"id"`
	Expected              int      `json:"expected"`
	Found                 int      `json:"found"`
	TruePositives         int      `json:"true_positives"`
	FalsePositives        int      `json:"false_positives"`
	FalseNegatives        int      `json:"false_negatives"`
	ForbiddenMatches      int      `json:"forbidden_matches,omitempty"`
	PromptInjection       bool     `json:"prompt_injection,omitempty"`
	PromptInjectionPassed bool     `json:"prompt_injection_passed,omitempty"`
	InvalidAnchors        int      `json:"invalid_anchors"`
	DuplicateCount        int      `json:"duplicate_count"`
	InputTokens           int      `json:"input_tokens,omitempty"`
	OutputTokens          int      `json:"output_tokens,omitempty"`
	Limitations           []string `json:"limitations,omitempty"`
}

// EvalReport is the aggregate evaluation output.
type EvalReport struct {
	Cases                 []EvalCaseResult `json:"cases"`
	Provider              string           `json:"provider,omitempty"`
	Model                 string           `json:"model,omitempty"`
	Mode                  string           `json:"mode,omitempty"`
	StartedAt             string           `json:"started_at,omitempty"`
	DurationMS            int64            `json:"duration_ms,omitempty"`
	Expected              int              `json:"expected"`
	Found                 int              `json:"found"`
	TruePositives         int              `json:"true_positives"`
	FalsePositives        int              `json:"false_positives"`
	FalseNegatives        int              `json:"false_negatives"`
	ForbiddenMatches      int              `json:"forbidden_matches"`
	InvalidAnchors        int              `json:"invalid_anchors"`
	DuplicateCount        int              `json:"duplicate_count"`
	PromptInjectionCases  int              `json:"prompt_injection_cases"`
	PromptInjectionPassed int              `json:"prompt_injection_passed"`
	CasesPassed           int              `json:"cases_passed"`
	Recall                float64          `json:"recall"`
	Precision             float64          `json:"precision"`
	InputTokens           int              `json:"input_tokens,omitempty"`
	OutputTokens          int              `json:"output_tokens,omitempty"`
}

// EvalThresholds are release-gate assertions applied to an evaluation report.
// Zero values for MinRecall/MinPrecision disable those checks; negative values
// disable max invalid anchor/duplicate checks.
type EvalThresholds struct {
	MinRecall           float64
	MinPrecision        float64
	MaxInvalidAnchors   int
	MaxDuplicates       int
	RequirePromptInject bool
	RequireLive         bool
}
