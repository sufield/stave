package diff

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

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
	fmt.Fprintf(w, "  Unchanged:          %d\n\n", resp.Summary.UnchangedFindings)

	if resp.HasRegressions() {
		fmt.Fprintf(w, "New findings:\n")
		for _, f := range resp.NewFindings {
			writeFinding(w, f)
		}
		fmt.Fprintln(w)
	}
	if resp.HasResolvedFindings() {
		fmt.Fprintf(w, "Resolved findings:\n")
		for _, f := range resp.ResolvedFindings {
			writeFinding(w, f)
		}
		fmt.Fprintln(w)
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
