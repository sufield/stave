package iam

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/sufield/stave/pkg/stave"
)

// Renderer writes a preflight result in one output format.
type Renderer interface {
	Render(w io.Writer, r *stave.PreflightResult) error
}

// NewRenderer maps --format to its Renderer. An unknown format is an input
// error (exit 2) that names the valid formats.
func NewRenderer(format string) (Renderer, error) {
	switch format {
	case "text", "":
		return TextRenderer{}, nil
	case "json":
		return JSONRenderer{}, nil
	}
	return nil, stave.NewInputError(fmt.Errorf("unknown --format %q", format), //nolint:wrapcheck // carries its own fix and reason
		"Use --format text (the default) or --format json.",
		"preflight writes findings only in those two formats.")
}

// JSONRenderer writes the full result for scripts and editors.
type JSONRenderer struct{}

// Render implements Renderer.
func (JSONRenderer) Render(w io.Writer, r *stave.PreflightResult) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	if err := enc.Encode(r); err != nil {
		return fmt.Errorf("encode preflight JSON: %w", err)
	}
	return nil
}

// TextRenderer writes findings, then what changed since the last run.
type TextRenderer struct{}

// Render implements Renderer.
func (TextRenderer) Render(w io.Writer, r *stave.PreflightResult) error {
	var b strings.Builder
	if len(r.Findings) == 0 {
		fmt.Fprintf(&b, "No findings in %s.\n", r.PolicyPath)
	} else {
		fmt.Fprintf(&b, "%d finding(s) in %s:\n\n", len(r.Findings), r.PolicyPath)
		for i := range r.Findings {
			writeFinding(&b, &r.Findings[i])
		}
	}
	if r.Compared {
		if len(r.New) == 0 && len(r.Fixed) == 0 {
			b.WriteString("\nNo change since the last run.\n")
		}
		writeChanges(&b, "New since the last run:", "+", r.New)
		writeChanges(&b, "Fixed since the last run:", "-", r.Fixed)
	}
	if r.Undecided > 0 {
		fmt.Fprintf(&b, "\n%d IAM control(s) need account context a policy alone can't give "+
			"(other policies, SCPs, usage). They were not checked; run `stave apply` on a snapshot for those.\n", r.Undecided)
	}
	if _, err := io.WriteString(w, b.String()); err != nil {
		return fmt.Errorf("write preflight text: %w", err)
	}
	return nil
}

func writeChanges(b *strings.Builder, title, mark string, fs []stave.PreflightFinding) {
	if len(fs) == 0 {
		return
	}
	fmt.Fprintf(b, "\n%s\n", title)
	for i := range fs {
		fmt.Fprintf(b, "  %s %s  %s\n", mark, fs[i].ControlID, fs[i].Name)
	}
}

func writeFinding(b *strings.Builder, f *stave.PreflightFinding) {
	fmt.Fprintf(b, "  [%s] %s  %s\n", strings.ToUpper(f.Severity), f.ControlID, f.Name)
	if len(f.Statements) > 0 {
		fmt.Fprintf(b, "      caused by: %s\n", strings.Join(f.Statements, ", "))
	}
	if f.Remediation != "" {
		line, _, _ := strings.Cut(strings.TrimSpace(f.Remediation), "\n")
		fmt.Fprintf(b, "      fix: %s\n", line)
	}
	b.WriteString("\n")
}
