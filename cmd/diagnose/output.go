package diagnose

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"

	"github.com/sufield/stave/cmd/cmdutil"
	diagops "github.com/sufield/stave/internal/cli/ops/diagnose"
	"github.com/sufield/stave/internal/cli/ui"
)

// Presenter handles formatting and writing diagnostic results.
type Presenter struct {
	W        io.Writer
	Format   cmdutil.OutputFormat
	Template string
}

// RenderReport writes a standard diagnostic report.
func (p *Presenter) RenderReport(report *diagops.DiagnosisReport) error {
	if p.Template != "" {
		if err := ui.ExecuteTemplate(p.W, p.Template, diagops.NewDiagnosisReadiness(report)); err != nil {
			return err //nolint:wrapcheck // names the flag.
		}
		return nil
	}
	renderer, err := NewReportRenderer(p.Format)
	if err != nil {
		return err
	}
	if err := renderer.Render(p.W, report); err != nil {
		return fmt.Errorf("render output: %w", err)
	}
	return nil
}

// RenderDetail writes a single-finding deep-dive result.
func (p *Presenter) RenderDetail(detail *diagops.FindingDetail) error {
	if p.Template != "" {
		if err := ui.ExecuteTemplate(p.W, p.Template, detail); err != nil {
			return err //nolint:wrapcheck // names the flag.
		}
		return nil
	}
	renderer, err := NewDetailRenderer(p.Format)
	if err != nil {
		return err
	}
	if err := renderer.Render(p.W, detail); err != nil {
		return fmt.Errorf("render output: %w", err)
	}
	return nil
}

// jsonTrace implements json.Marshaler for lazy trace rendering.
// The encoder calls MarshalJSON only when it reaches the field.
type jsonTrace struct {
	trace *diagops.FindingTrace
}

func (jt jsonTrace) MarshalJSON() ([]byte, error) {
	if jt.trace == nil || jt.trace.Raw == nil {
		return []byte("null"), nil
	}
	var buf bytes.Buffer
	if err := jt.trace.Raw.RenderJSON(&buf); err != nil {
		return nil, fmt.Errorf("render trace JSON: %w", err)
	}
	return buf.Bytes(), nil
}

func writeFindingDetailJSON(w io.Writer, detail *diagops.FindingDetail) error {
	type detailOutput struct {
		Control         diagops.FindingControlSummary   `json:"control"`
		Asset           diagops.FindingAssetSummary     `json:"asset"`
		Evidence        diagops.FindingEvidence         `json:"evidence"`
		Trace           *jsonTrace                      `json:"trace,omitempty"`
		Remediation     *diagops.RemediationSpec        `json:"remediation,omitempty"`
		RemediationPlan *diagops.FindingRemediationPlan `json:"fix_plan,omitempty"`
		NextSteps       []string                        `json:"next_steps"`
	}
	out := detailOutput{
		Control:         detail.Control,
		Asset:           detail.Asset,
		Evidence:        detail.Evidence,
		Remediation:     detail.Remediation,
		RemediationPlan: detail.RemediationPlan,
		NextSteps:       detail.NextSteps,
	}
	if detail.Trace != nil {
		out.Trace = &jsonTrace{trace: detail.Trace}
	}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}
