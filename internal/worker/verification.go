package worker

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/purplepanther/purplepanther/internal/verify"
)

// copyWorkspaceTree copies a bounded repository workspace for baseline
// verification without following symlinks.
func copyWorkspaceTree(src, dst string) error {
	return filepath.WalkDir(src, func(current string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(src, current)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return os.MkdirAll(target, 0o750)
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return nil
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o750); err != nil {
			return err
		}
		in, err := os.Open(current)
		if err != nil {
			return err
		}
		out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, info.Mode().Perm())
		if err != nil {
			_ = in.Close()
			return err
		}
		_, copyErr := io.Copy(out, in)
		closeOutErr := out.Close()
		closeInErr := in.Close()
		if copyErr != nil {
			return copyErr
		}
		if closeOutErr != nil {
			return closeOutErr
		}
		return closeInErr
	})
}

func remediationVerificationSection(verification *verify.Run) string {
	if verification == nil {
		return "### Verification\n\nNot configured.\n\n"
	}
	var b strings.Builder
	b.WriteString("### Verification\n\n")
	fmt.Fprintf(&b, "- **Status:** `%s`\n", verification.Status)
	if verification.Summary != "" {
		fmt.Fprintf(&b, "- %s\n", verification.Summary)
	}
	phases := []struct {
		name   string
		result verify.PhaseResult
	}{
		{name: "Baseline", result: verification.Result.Baseline},
		{name: "Candidate", result: verification.Result.Candidate},
	}
	for _, phase := range phases {
		if len(phase.result.Commands) == 0 {
			continue
		}
		fmt.Fprintf(&b, "\n**%s:** `%s`\n\n", phase.name, phase.result.Status)
		for _, command := range phase.result.Commands {
			fmt.Fprintf(&b, "- `%s` in `%s` (%s) — `%s` (%d ms)\n",
				command.Command, command.Project, command.Runner, command.Status, command.DurationMS)
		}
	}
	b.WriteString("\n")
	return b.String()
}
