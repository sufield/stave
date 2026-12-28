package diff

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	diffops "github.com/sufield/stave/internal/cli/ops/diff"
)

// Renderer is the format dispatch for comparing two evaluation files.
type Renderer interface {
	Render(w io.Writer, resp *diffops.CIDiffResponse) error
}

// JSONRenderer encodes the diff response as indented JSON.
type JSONRenderer struct{}

// Render implements Renderer.
func (JSONRenderer) Render(w io.Writer, resp *diffops.CIDiffResponse) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(resp)
}

// TextRenderer writes a human-readable summary.
type TextRenderer struct{}

// Render implements Renderer.
func (TextRenderer) Render(w io.Writer, resp *diffops.CIDiffResponse) error {
	fmt.Fprintf(w, "CI Diff: %s vs %s\n\n", resp.CurrentEvaluation, resp.BaselineEvaluation)
	fmt.Fprintf(w, "  Baseline findings:  %d\n", resp.Summary.BaselineFindings)
	fmt.Fprintf(w, "  Current findings:   %d\n", resp.Summary.CurrentFindings)
	fmt.Fprintf(w, "  New:                %d\n", resp.Summary.NewFindings)
	fmt.Fprintf(w, "  Resolved:           %d\n", resp.Summary.ResolvedFindings)
	fmt.Fprintf(w, "  Unchanged:          %d\n", resp.Summary.UnchangedFindings)
	fmt.Fprintf(w, "  Not seen:           %d\n", resp.Summary.NotSeenFindings)
	fmt.Fprintf(w, "  Undecided:          %d\n\n", resp.Summary.UndecidedFindings)

	if resp.HasRegressions() {
		fmt.Fprintf(w, "New findings:\n")
		for i := range resp.NewFindings {
			writeFinding(w, resp.NewFindings[i])
		}
		fmt.Fprintln(w)
	}
	if resp.HasResolvedFindings() {
		fmt.Fprintf(w, "Resolved findings:\n")
		for i := range resp.ResolvedFindings {
			writeFinding(w, resp.ResolvedFindings[i])
		}
		fmt.Fprintln(w)
	}
	if len(resp.NotSeenFindings) > 0 {
		fmt.Fprintf(w, "Not seen (the asset is missing from the newest snapshot):\n")
		for i := range resp.NotSeenFindings {
			f := &resp.NotSeenFindings[i]
			writeFinding(w, *f)
			if !f.LastSeenAt.IsZero() {
				fmt.Fprintf(w, "    Last seen %s\n", f.LastSeenAt.UTC().Format(time.RFC3339))
			}
		}
		fmt.Fprintln(w)
	}
	if len(resp.UndecidedFindings) > 0 {
		fmt.Fprintf(w, "Undecided (not known to be fixed):\n")
		for i := range resp.UndecidedFindings {
			f := &resp.UndecidedFindings[i]
			writeFinding(w, *f)
			if len(f.MissingFields) > 0 {
				fmt.Fprintf(w, "    Missing: %s\n", strings.Join(f.MissingFields, ", "))
			}
			if f.Reason != "" {
				fmt.Fprintf(w, "    Reason: %s\n", f.Reason)
			}
		}
		fmt.Fprintln(w)
	}
	if resp.Note != "" {
		fmt.Fprintf(w, "Note: %s\n", resp.Note)
	}
	return nil
}

// writeFinding prints one entry. A chain has no control and no asset type.
func writeFinding(w io.Writer, f diffops.BaselineFinding) {
	if f.Chain == "" {
		fmt.Fprintf(w, "  %s on %s (%s)\n", f.ControlID, f.AssetID, f.AssetType)
		return
	}
	fmt.Fprintf(w, "  Attack chain %s on %s\n", f.Chain, f.AssetID)
	what, _, more := strings.Cut(strings.Join(strings.Fields(f.ChainDescription), " "), ". ")
	if more {
		what += "."
	}
	if what != "" {
		fmt.Fprintf(w, "    %s\n", what)
	}
}

// NewRenderer maps a format string to its concrete Renderer.
func NewRenderer(format string) (Renderer, error) {
	switch format {
	case "json", "":
		return JSONRenderer{}, nil
	case "text":
		return TextRenderer{}, nil
	}
	return nil, fmt.Errorf("unknown format %q (valid: json, text)", format)
}
