package remediation

import (
	"github.com/sufield/stave/internal/core/evaluation"
	"github.com/sufield/stave/internal/core/kernel"
)

// Specialist generates a remediation plan for a specific class of security risk.
type Specialist interface {
	Plan(f *Finding) *evaluation.RemediationPlan
}

// Planner generates machine-readable remediation plans (Fix Plans) for violations.
type Planner struct {
	specialists map[kernel.ControlClass]Specialist
}

// Compile-time check: Planner satisfies FindingEnricher.
var _ FindingEnricher = (*Planner)(nil)

// NewPlanner creates a remediation planner populated with default specialists.
func NewPlanner() *Planner {
	p := &Planner{
		specialists: make(map[kernel.ControlClass]Specialist),
	}
	p.Register(kernel.ClassPublicExposure, publicExposurePlanner{})
	return p
}

// Register binds a specialist to a control class.
func (p *Planner) Register(class kernel.ControlClass, s Specialist) {
	p.specialists[class] = s
}

// PlanFor returns a remediation plan for the finding's control class,
// or nil if no specialist is registered for that class.
func (p *Planner) PlanFor(f *Finding) *evaluation.RemediationPlan {
	if s, ok := p.specialists[f.ControlID.Classify()]; ok {
		return s.Plan(f)
	}
	return nil
}

// EnrichFindings combines raw violations with their remediation specs and plans.
// A nil result returns a nil slice so callers that thread a possibly-empty
// assessment through this method don't panic on result.Findings.
func (p *Planner) EnrichFindings(result *evaluation.ComplianceReport) []Finding {
	if result == nil {
		return nil
	}
	return p.enrichSlice(result.Findings)
}

// EnrichIndeterminateFindings processes the report's IndeterminateFindings
// slice. These are findings that fired on absent fields only — coverage
// gaps, not confirmed violations.
func (p *Planner) EnrichIndeterminateFindings(result *evaluation.ComplianceReport) []Finding {
	if result == nil {
		return nil
	}
	return p.enrichSlice(result.IndeterminateFindings)
}

// EnrichMarkerFindings is the same shape as EnrichFindings but
// processes the report's MarkerFindings slice. Markers typically
// carry no remediation (they record a fact, not a fix), but the
// planner is invoked anyway so any marker that DOES author a
// suppression or annotation flow gets it surfaced.
func (p *Planner) EnrichMarkerFindings(result *evaluation.ComplianceReport) []Finding {
	if result == nil {
		return nil
	}
	return p.enrichSlice(result.MarkerFindings)
}

// enrichSlice is the shared core: walks a slice of evaluation.Findings
// and projects each into a remediation.Finding with spec + plan
// resolved + command parameterized. Used by both the violation
// (EnrichFindings) and marker (EnrichMarkerFindings) paths so the
// per-element transformation stays in one place.
func (p *Planner) enrichSlice(findings []evaluation.Finding) []Finding {
	enriched := make([]Finding, len(findings))
	for i := range findings {
		f := &findings[i]
		findingWithPlan := Finding{
			Finding:         *f,
			RemediationSpec: resolveSpec(f),
		}
		findingWithPlan.RemediationPlan = p.PlanFor(&findingWithPlan)
		ensurePlan(&findingWithPlan)
		enriched[i] = findingWithPlan
	}
	return enriched
}

// ensurePlan gives a finding whose control has remediation guidance a
// minimal plan (its target) when no class-specific plan exists, so every
// such finding carries a fix_plan.
func ensurePlan(f *Finding) {
	if f.RemediationSpec.Action == "" || f.RemediationPlan != nil {
		return
	}
	f.RemediationPlan = &evaluation.RemediationPlan{
		Target: evaluation.RemediationTarget{
			AssetID:   f.AssetID,
			AssetType: f.AssetType,
		},
	}
}
