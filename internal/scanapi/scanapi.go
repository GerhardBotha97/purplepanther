// Package scanapi defines the authenticated internal protocol shared by the
// PurplePanther worker and its self-hosted runner for isolated scanner
// execution.
package scanapi

import (
	"fmt"
	"path"
	"strings"

	"github.com/purplepanther/purplepanther/internal/sca"
	"github.com/purplepanther/purplepanther/internal/scanner"
)

// Scanner identifiers accepted by the generic runner scan API.
const (
	ScannerBetterleaks = "betterleaks"
	ScannerSyft        = "syft"
	// ScannerOSV is reserved for the future OSV-Scanner adapter. Adding the
	// scanner only requires registering an executor on the runner; the wire
	// protocol does not change.
	ScannerOSV = "osv-scanner"
)

// Outcome is the scanner execution outcome reported by the runner.
type Outcome string

const (
	OutcomeComplete   Outcome = "complete"
	OutcomeIncomplete Outcome = "incomplete"
	OutcomeTimeout    Outcome = "timeout"
	OutcomeError      Outcome = "error"
)

// Betterleaks scan modes.
const (
	ModeFilesystem = "filesystem"
	ModeGit        = "git"
	ModeDiff       = "diff"
)

const (
	// MaxConfigBytes bounds an inline Betterleaks configuration file.
	MaxConfigBytes = 1 << 20
	// MaxDiffBytes bounds an inline pull request diff sent to Betterleaks.
	MaxDiffBytes = 32 << 20
	// MaxSpecBytes bounds the JSON spec form field.
	MaxSpecBytes = MaxDiffBytes + MaxConfigBytes + 64<<10
)

// Spec is the trusted scan request payload. It may carry an HMAC key, scanner
// configuration, or diff content and must never be logged by the runner or the
// worker transport.
type Spec struct {
	Scanner      string `json:"scanner"`
	Repository   string `json:"repository,omitempty"`
	Revision     string `json:"revision,omitempty"`
	Mode         string `json:"mode,omitempty"`
	BaseRevision string `json:"base_revision,omitempty"`
	HeadRevision string `json:"head_revision,omitempty"`
	History      bool   `json:"history,omitempty"`
	MaxCommits   int    `json:"max_commits,omitempty"`
	Diff         string `json:"diff,omitempty"`
	Config       string `json:"config,omitempty"`
	ConfigName   string `json:"config_name,omitempty"`
	HMACKey      string `json:"hmac_key,omitempty"`
}

// Result is the normalized scanner response. Findings and packages match the
// worker's existing scanner.Finding and sca.Package structs.
type Result struct {
	Scanner        string            `json:"scanner"`
	Outcome        Outcome           `json:"outcome"`
	Findings       []scanner.Finding `json:"findings,omitempty"`
	Packages       []sca.Package     `json:"packages,omitempty"`
	Coverage       scanner.Coverage  `json:"coverage"`
	Limitations    []string          `json:"limitations,omitempty"`
	Diagnostics    []string          `json:"diagnostics,omitempty"`
	DurationMS     int64             `json:"duration_ms"`
	ScannerVersion string            `json:"scanner_version,omitempty"`
	// Retryable marks runner infrastructure failures (image pull, volume,
	// container create/start) that the worker should retry via the durable job
	// queue instead of recording as a completed incomplete scan.
	Retryable bool `json:"retryable,omitempty"`
}

// NormalizeScannerID normalizes a scanner identifier.
func NormalizeScannerID(value string) string {
	return strings.ToLower(strings.TrimSpace(value))
}

// SupportedScanner reports whether this version of the wire contract knows the
// requested scanner id. ScannerOSV is recognized as a reserved future adapter
// so enabling it later only requires registering a runner executor.
func SupportedScanner(value string) bool {
	switch NormalizeScannerID(value) {
	case ScannerBetterleaks, ScannerSyft, ScannerOSV:
		return true
	default:
		return false
	}
}

// NormalizeSpec validates and normalizes a scan spec.
func NormalizeSpec(spec Spec) (Spec, error) {
	spec.Scanner = NormalizeScannerID(spec.Scanner)
	if !SupportedScanner(spec.Scanner) {
		if spec.Scanner == "" {
			return Spec{}, fmt.Errorf("scan spec requires a scanner")
		}
		return Spec{}, fmt.Errorf("unsupported scanner %q", spec.Scanner)
	}
	spec.Repository = strings.TrimSpace(spec.Repository)
	spec.Revision = strings.TrimSpace(spec.Revision)
	if len(spec.Diff) > MaxDiffBytes {
		return Spec{}, fmt.Errorf("diff input exceeds %d bytes", MaxDiffBytes)
	}
	if len(spec.Config) > MaxConfigBytes {
		return Spec{}, fmt.Errorf("scanner config exceeds %d bytes", MaxConfigBytes)
	}
	if len(spec.HMACKey) > 4096 {
		return Spec{}, fmt.Errorf("HMAC key is too large")
	}
	if spec.MaxCommits < 0 || spec.MaxCommits > 5000 {
		return Spec{}, fmt.Errorf("max_commits must be between 0 and 5000")
	}
	if spec.Scanner != ScannerBetterleaks {
		return spec, nil
	}

	mode := strings.ToLower(strings.TrimSpace(spec.Mode))
	if mode == "" {
		switch {
		case spec.Diff != "":
			mode = ModeDiff
		case spec.HeadRevision != "" || spec.History:
			mode = ModeGit
		default:
			mode = ModeFilesystem
		}
	}
	switch mode {
	case ModeFilesystem:
		if spec.Diff != "" {
			return Spec{}, fmt.Errorf("scan mode %q does not accept diff input", mode)
		}
	case ModeGit:
		if spec.Diff != "" {
			return Spec{}, fmt.Errorf("scan mode %q does not accept diff input", mode)
		}
	case ModeDiff:
		if spec.Diff == "" {
			return Spec{}, fmt.Errorf("scan mode %q requires diff input", mode)
		}
	default:
		return Spec{}, fmt.Errorf("unsupported betterleaks scan mode %q", spec.Mode)
	}
	spec.Mode = mode

	if spec.Config != "" {
		name := strings.TrimSpace(spec.ConfigName)
		if name == "" {
			name = "betterleaks-config.toml"
		}
		if name != path.Base(name) || name == "." || name == ".." ||
			strings.ContainsAny(name, `/\`) || strings.ContainsRune(name, '\x00') || len(name) > 128 {
			return Spec{}, fmt.Errorf("invalid scanner config name")
		}
		spec.ConfigName = name
	} else {
		spec.ConfigName = ""
	}
	return spec, nil
}
