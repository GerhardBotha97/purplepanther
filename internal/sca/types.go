// Package sca parses local dependency inventory and matches it against a
// validated advisory snapshot.
package sca

// Package is one resolved dependency occurrence.
type Package struct {
	Ecosystem  string `json:"ecosystem"`
	Name       string `json:"name"`
	Version    string `json:"version"`
	PURL       string `json:"purl,omitempty"`
	License    string `json:"license,omitempty"`
	Scope      string `json:"scope"`
	SourceFile string `json:"source_file"`
	Direct     bool   `json:"direct"`
}

// Inventory is one revision-scoped dependency inventory.
type Inventory struct {
	Revision    string    `json:"revision,omitempty"`
	Packages    []Package `json:"packages"`
	Files       []string  `json:"files"`
	Limitations []string  `json:"limitations,omitempty"`
}

// Advisory is a validated advisory record used by the local matcher.
type Advisory struct {
	ID           string   `json:"id"`
	Title        string   `json:"title"`
	Summary      string   `json:"summary"`
	Severity     string   `json:"severity"`
	Ecosystem    string   `json:"ecosystem"`
	Package      string   `json:"package"`
	Affected     []string `json:"affected"`
	FixedVersion string   `json:"fixed_version,omitempty"`
	Aliases      []string `json:"aliases,omitempty"`
	Withdrawn    bool     `json:"withdrawn,omitempty"`
}

// AdvisoryMatch is one affected package/advisory pair.
type AdvisoryMatch struct {
	Advisory       Advisory `json:"advisory"`
	Package        Package  `json:"package"`
	MatcherVersion string   `json:"-"`
}
