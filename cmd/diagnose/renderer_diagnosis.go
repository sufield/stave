package diagnose

import (
	"fmt"
	"io"

	"github.com/sufield/stave/cmd/cmdutil"
	diagops "github.com/sufield/stave/internal/cli/ops/diagnose"
	"github.com/sufield/stave/internal/cli/ui"
)

// `stave diagnose` renders two distinct payloads through the Presenter:
// the standard diagnostic report and the single-finding deep-dive
// detail. Each payload gets its own Renderer interface keyed by the
// payload it renders; the factories share the typed-format contract but
// the concrete types and dispatch tables are per-payload. Same shape as
// cmd/nep's multi-payload convention.

// --- ReportRenderer ---

// ReportRenderer is the polymorphic format-dispatch interface for the
// standard diagnostic report. Concrete implementations delegate to
// diagops.WriteDiagnosisJSON (JSON) or diagops.WriteDiagnosisText (text).
//
// The text renderer carries the writer it will render to because the
// severity-label colorizer closure depends on the destination writer's
// TTY state.
type ReportRenderer interface {
	Render(w io.Writer, report *diagops.DiagnosisReport) error
}

// ReportJSONRenderer emits the diagnostic report as JSON.
type ReportJSONRenderer struct{}

// Render implements ReportRenderer.
func (ReportJSONRenderer) Render(w io.Writer, report *diagops.DiagnosisReport) error {
	if err := diagops.WriteDiagnosisJSON(w, report); err != nil {
		return fmt.Errorf("write diagnosis JSON: %w", err)
	}
	return nil
}

// ReportTextRenderer emits the diagnostic report as human-readable text.
type ReportTextRenderer struct{}

// Render implements ReportRenderer.
func (ReportTextRenderer) Render(w io.Writer, report *diagops.DiagnosisReport) error {
	if err := diagops.WriteDiagnosisText(w, report, func(level, msg string) string {
		return ui.SeverityLabel(level, msg, w)
	}); err != nil {
		return fmt.Errorf("write diagnosis text: %w", err)
	}
	return nil
}

// NewReportRenderer maps a typed OutputFormat to its concrete renderer.
// The enum is validated upstream at flag-parse time, so an unknown
// format here is defensive: it surfaces an explicit error rather than
// silently falling through to a default.
func NewReportRenderer(format cmdutil.OutputFormat) (ReportRenderer, error) {
	switch format {
	case cmdutil.FormatJSON:
		return ReportJSONRenderer{}, nil
	case cmdutil.FormatText:
		return ReportTextRenderer{}, nil
	}
	return nil, fmt.Errorf("unsupported format %q (expected: text | json)", format)
}

// --- DetailRenderer ---

// DetailRenderer is the polymorphic format-dispatch interface for the
// single-finding deep-dive result. Concrete implementations delegate to
// writeFindingDetailJSON (JSON) or diagops.WriteFindingDetailText (text).
type DetailRenderer interface {
	Render(w io.Writer, detail *diagops.FindingDetail) error
}

// DetailJSONRenderer emits the finding detail as JSON.
type DetailJSONRenderer struct{}

// Render implements DetailRenderer.
func (DetailJSONRenderer) Render(w io.Writer, detail *diagops.FindingDetail) error {
	if err := writeFindingDetailJSON(w, detail); err != nil {
		return fmt.Errorf("write finding detail JSON: %w", err)
	}
	return nil
}

// DetailTextRenderer emits the finding detail as human-readable text.
type DetailTextRenderer struct{}

// Render implements DetailRenderer.
func (DetailTextRenderer) Render(w io.Writer, detail *diagops.FindingDetail) error {
	if err := diagops.WriteFindingDetailText(w, detail); err != nil {
		return fmt.Errorf("write finding detail text: %w", err)
	}
	return nil
}

// NewDetailRenderer maps a typed OutputFormat to its concrete renderer.
// The enum is validated upstream at flag-parse time, so an unknown
// format here is defensive: it surfaces an explicit error rather than
// silently falling through to a default.
func NewDetailRenderer(format cmdutil.OutputFormat) (DetailRenderer, error) {
	switch format {
	case cmdutil.FormatJSON:
		return DetailJSONRenderer{}, nil
	case cmdutil.FormatText:
		return DetailTextRenderer{}, nil
	}
	return nil, fmt.Errorf("unsupported format %q (expected: text | json)", format)
}

// detailGatingError returns the post-render exit-code error for the
// finding detail view. runDetailMode only runs after InspectViolation
// has confirmed a violation, so the detail view is always rendering a
// known violation — emit the gating exit code unless the operator
// asked for JSON, where the document itself carries the violation
// signal. The json/text decision lives here in a typed switch rather
// than in an inline bool branch at the call site.
func detailGatingError(format cmdutil.OutputFormat) error {
	if format.IsJSON() {
		return nil
	}
	return ui.ErrViolationsFound
}
