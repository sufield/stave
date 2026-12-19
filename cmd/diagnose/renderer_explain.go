package diagnose

import (
	"fmt"
	"io"

	"github.com/sufield/stave/cmd/cmdutil"
	"github.com/sufield/stave/internal/util/jsonutil"
	"github.com/sufield/stave/pkg/stave"
)

// ExplainResultRenderer is the polymorphic format-dispatch interface
// for `stave explain`. Concrete implementations delegate to
// jsonutil.WriteIndented (JSON) or text.WriteExplainText (text).
//
// Two formats: json and text (default).
type ExplainResultRenderer interface {
	Render(w io.Writer, result stave.ExplainResult) error
}

// ExplainResultJSONRenderer emits the explain result as indented JSON.
type ExplainResultJSONRenderer struct{}

// Render implements ExplainResultRenderer.
func (ExplainResultJSONRenderer) Render(w io.Writer, result stave.ExplainResult) error {
	if err := jsonutil.WriteIndented(w, result); err != nil {
		return fmt.Errorf("write explain JSON: %w", err)
	}
	return nil
}

// ExplainResultTextRenderer emits the explain result as human-readable
// text.
type ExplainResultTextRenderer struct{}

// Render implements ExplainResultRenderer.
func (ExplainResultTextRenderer) Render(w io.Writer, result stave.ExplainResult) error {
	if err := stave.WriteExplainText(w, result); err != nil {
		return fmt.Errorf("write explain text: %w", err)
	}
	return nil
}

// NewExplainResultRenderer maps a typed OutputFormat to its concrete
// renderer. The enum is validated upstream at flag-parse time, so an
// unknown format here is defensive: it surfaces an explicit error
// rather than silently falling through to a default.
func NewExplainResultRenderer(format cmdutil.OutputFormat) (ExplainResultRenderer, error) {
	switch format {
	case cmdutil.FormatJSON:
		return ExplainResultJSONRenderer{}, nil
	case cmdutil.FormatText:
		return ExplainResultTextRenderer{}, nil
	}
	return nil, fmt.Errorf("unsupported format %q (expected: text | json)", format)
}
