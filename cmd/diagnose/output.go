package diagnose

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"

	"github.com/sufield/stave/cmd/cmdutil"
	"github.com/sufield/stave/internal/cli/ui"
	"github.com/sufield/stave/pkg/stave"
)

// Presenter handles formatting and writing diagnostic results.
// The writer W must be pre-resolved by the caller (use io.Discard for quiet mode).
type Presenter struct {
	W        io.Writer
	Format   cmdutil.OutputFormat
	Template string
}

// RenderReport writes a standard diagnostic report.
func (p *Presenter) RenderReport(report *stave.DiagnosisReport) error {
	if p.Template != "" {
		if err := ui.ExecuteTemplate(p.W, p.Template, stave.NewDiagnosisReadiness(report)); err != nil {
			return fmt.Errorf("execute template: %w", err)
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
func (p *Presenter) RenderDetail(detail *stave.FindingDetail) error {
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
	trace *stave.FindingTrace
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

func writeFindingDetailJSON(w io.Writer, detail *stave.FindingDetail) error {
	type detailOutput struct {
		Control         stave.FindingControlSummary   `json:"control"`
		Asset           stave.FindingAssetSummary     `json:"asset"`
		Evidence        stave.FindingEvidence         `json:"evidence"`
		Trace           *jsonTrace                    `json:"trace,omitempty"`
		Remediation     *stave.RemediationSpec        `json:"remediation,omitempty"`
		RemediationPlan *stave.FindingRemediationPlan `json:"fix_plan,omitempty"`
		NextSteps       []string                      `json:"next_steps"`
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
