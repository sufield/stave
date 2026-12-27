package diagnose

import (
	"strings"

	appeval "github.com/sufield/stave/internal/app/eval"
	"github.com/sufield/stave/internal/core/asset"
	policy "github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/internal/core/evaluation"
	"github.com/sufield/stave/internal/core/evaluation/diagnosis"
	"github.com/sufield/stave/internal/core/kernel"
)

// SanitizeDiagnosisReport returns a deep copy of the report with asset
// identifiers replaced by deterministic tokens.
func SanitizeDiagnosisReport(s kernel.IDSanitizer, r *diagnosis.Report) *diagnosis.Report {
	if r == nil {
		return nil
	}
	out := *r
	out.Issues = make([]diagnosis.Insight, len(r.Issues))
	for i, d := range r.Issues {
		out.Issues[i] = sanitizeDiagnosisIssue(s, d)
	}
	return &out
}

func sanitizeDiagnosisIssue(s kernel.IDSanitizer, d diagnosis.Insight) diagnosis.Insight {
	if d.AssetID == "" {
		return d
	}
	raw := string(d.AssetID)
	token := s.ID(raw)
	d.AssetID = asset.ID(token)
	d.Evidence = strings.ReplaceAll(d.Evidence, raw, token)
	return d
}

// SanitizeFindingDetail returns a copy of d with the asset ID, observed values
// and trace masked; the trace is masked in place. A trace that can't mask itself is left out.
func SanitizeFindingDetail(s kernel.Sanitizer, d *evaluation.FindingDetail) *evaluation.FindingDetail {
	if d == nil {
		return nil
	}
	out := *d
	raw := string(d.Asset.ID)
	token := s.ID(raw)
	out.Asset.ID = asset.ID(token)
	out.Evidence = appeval.SanitizeEvidence(s, d.Evidence)
	if d.RemediationPlan != nil {
		plan := *d.RemediationPlan
		plan.Target.AssetID = asset.ID(token)
		plan.ID = policy.RemediationPlanID(s.ID(string(plan.ID))) // a hash of the asset ID
		out.RemediationPlan = &plan
	}
	out.Trace = nil
	if d.HasTrace() {
		if t, ok := d.Trace.Raw.(interface{ Sanitize(kernel.IDSanitizer) }); ok {
			t.Sanitize(s)
			out.Trace = d.Trace
		}
	}
	out.NextSteps = make([]string, len(d.NextSteps))
	for i, step := range d.NextSteps {
		out.NextSteps[i] = strings.ReplaceAll(step, raw, token)
	}
	return &out
}
