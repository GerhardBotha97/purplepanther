// Package codegraph builds a bounded, deterministic functionality graph for a
// repository checked out in a scan workspace. It never executes repository
// code, never calls a model, and stores only paths, symbol names, line spans,
// and short explanations in the graph snapshot.
package codegraph

// SchemaVersion identifies the persisted snapshot shape.
const SchemaVersion = 1

// ExtractorVersion identifies extraction and layout rules. Maps built by an
// older extractor are refreshed automatically by the background backfill.
const ExtractorVersion = 2

// Snapshot is the versioned graph document stored per scan revision.
type Snapshot struct {
	SchemaVersion    int         `json:"schema_version"`
	ExtractorVersion int         `json:"extractor_version"`
	Revision         string      `json:"revision,omitempty"`
	Stats            Stats       `json:"stats"`
	Limitations      []string    `json:"limitations,omitempty"`
	Subsystems       []Subsystem `json:"subsystems"`
	Nodes            []Node      `json:"nodes"`
	Edges            []Edge      `json:"edges"`
	Insights         Insights    `json:"insights"`
}

// Stats summarizes extraction coverage and budget use.
type Stats struct {
	FilesScanned     int             `json:"files_scanned"`
	SourceCandidates int             `json:"source_candidates"`
	FilesIndexed     int             `json:"files_indexed"`
	Nodes            int             `json:"nodes"`
	Edges            int             `json:"edges"`
	Symbols          int             `json:"symbols"`
	Subsystems       int             `json:"subsystems"`
	Truncated        bool            `json:"truncated"`
	Languages        []LanguageCount `json:"languages"`
}

// LanguageCount reports indexed source files and lines for one language.
type LanguageCount struct {
	Language string `json:"language"`
	Files    int    `json:"files"`
	Lines    int    `json:"lines"`
}

// Subsystem is a coarse functional grouping such as internal/api or web/src.
type Subsystem struct {
	ID        string     `json:"id"`
	Label     string     `json:"label"`
	NodeCount int        `json:"node_count"`
	Position  [3]float64 `json:"position"`
}

// Node kinds and symbol kinds shared with the console.
const (
	NodeSubsystem = "subsystem"
	NodeModule    = "module"
	NodeSymbol    = "symbol"
	NodeManifest  = "manifest"
	NodeDoc       = "doc"

	EdgeContains = "contains"
	EdgeImports  = "imports"
	EdgeCalls    = "calls"

	ProvenanceExtracted = "EXTRACTED"
	ProvenanceInferred  = "INFERRED"
)

// Node is one vertex in the functionality graph.
type Node struct {
	ID            string     `json:"id"`
	Label         string     `json:"label"`
	QualifiedName string     `json:"qualified_name,omitempty"`
	Kind          string     `json:"kind"`
	SymbolKind    string     `json:"symbol_kind,omitempty"`
	Subsystem     string     `json:"subsystem"`
	Language      string     `json:"language,omitempty"`
	Path          string     `json:"path,omitempty"`
	StartLine     int        `json:"start_line,omitempty"`
	EndLine       int        `json:"end_line,omitempty"`
	Lines         int        `json:"lines,omitempty"`
	Degree        int        `json:"degree"`
	Exported      bool       `json:"exported,omitempty"`
	Position      [3]float64 `json:"position"`
}

// Edge is one explained connection between two nodes.
type Edge struct {
	Source     string  `json:"source"`
	Target     string  `json:"target"`
	Relation   string  `json:"relation"`
	Provenance string  `json:"provenance"`
	Confidence float64 `json:"confidence"`
	Reason     string  `json:"reason,omitempty"`
	Path       string  `json:"path,omitempty"`
	Line       int     `json:"line,omitempty"`
}

// Insights are cheap deterministic highlights derived from graph structure.
type Insights struct {
	Hubs   []Hub      `json:"hubs"`
	Cycles [][]string `json:"cycles,omitempty"`
}

// Hub is a highly connected non-subsystem node.
type Hub struct {
	ID        string `json:"id"`
	Label     string `json:"label"`
	Kind      string `json:"kind"`
	Subsystem string `json:"subsystem"`
	Degree    int    `json:"degree"`
	Path      string `json:"path,omitempty"`
}
