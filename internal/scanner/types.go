package scanner

import "context"

// Outcome is the typed result of one analyzer execution.
type Outcome string

const (
	OutcomeSuccess     Outcome = "success"
	OutcomeIncomplete  Outcome = "incomplete"
	OutcomeError       Outcome = "error"
	OutcomeTimeout     Outcome = "timeout"
	OutcomeUnsupported Outcome = "unsupported"
)

// Finding is the normalized deterministic finding contract.
type Finding struct {
	Engine      string         `json:"engine"`
	RuleID      string         `json:"rule_id"`
	Title       string         `json:"title"`
	Message     string         `json:"message,omitempty"`
	Severity    string         `json:"severity"`
	Confidence  float64        `json:"confidence,omitempty"`
	Path        string         `json:"path"`
	StartLine   int            `json:"start_line"`
	EndLine     int            `json:"end_line"`
	Commit      string         `json:"commit,omitempty"`
	Fingerprint string         `json:"fingerprint,omitempty"`
	Evidence    map[string]any `json:"evidence,omitempty"`
}

// Coverage describes what the analyzer actually inspected.
type Coverage struct {
	Status       string   `json:"status"`
	FilesScanned int      `json:"files_scanned,omitempty"`
	BytesScanned int64    `json:"bytes_scanned,omitempty"`
	Warnings     []string `json:"warnings,omitempty"`
}

// Result is the normalized output of a deterministic analyzer.
type Result struct {
	Outcome        Outcome           `json:"outcome"`
	Findings       []Finding         `json:"findings"`
	Coverage       Coverage          `json:"coverage"`
	Diagnostics    []string          `json:"diagnostics,omitempty"`
	ScannerVersion string            `json:"scanner_version,omitempty"`
	Artifacts      map[string][]byte `json:"-"`
}

// Request is the trusted input to a deterministic analyzer.
type Request struct {
	RepoPath     string
	BaseRevision string
	HeadRevision string
	Diff         string
	History      bool
	MaxCommits   int
	WorkDir      string
	ConfigPath   string
	HMACKey      string
	Binary       string
}

// Adapter is the deterministic scanner contract.
type Adapter interface {
	Name() string
	Scan(ctx context.Context, req Request) (Result, error)
}
