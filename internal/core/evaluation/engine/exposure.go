package engine

import (
	"fmt"
	"strings"

	"github.com/sufield/stave/internal/core/asset"
	policy "github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/internal/core/evaluation"
	"github.com/sufield/stave/internal/core/evaluation/exposure"
	"github.com/sufield/stave/internal/core/predicate"
)

const (
	propExposureSource  = "exposure_source"
	propProtectedPrefix = "protected_prefix"
	valNotConfigured    = "not_configured"
	valConfigOverlap    = "config_overlap"
)

// prefixEvaluator groups the lifecycle and control that travel together
// through every prefix-exposure helper, eliminating repeated parameter passing.
type prefixEvaluator struct {
	lifecycle *asset.ExposureLifecycle
	ctl       *policy.ControlDefinition
}

// EvaluatePrefixExposureForRow evaluates whether protected prefixes are publicly readable.
func EvaluatePrefixExposureForRow(
	lifecycle *asset.ExposureLifecycle,
	ctl *policy.ControlDefinition,
) (evaluation.ResourceCheck, []*evaluation.Finding) {
	e := prefixEvaluator{lifecycle: lifecycle, ctl: ctl}
	return e.evaluate()
}

func (e *prefixEvaluator) evaluate() (evaluation.ResourceCheck, []*evaluation.Finding) {
	prefixRow := newPrefixExposureRow(e.lifecycle, e.ctl)

	// 1. Validate Control Configuration
	allowed, protected := prefixExposureSets(e.ctl)

	if protected.Empty() {
		return e.configIssue(prefixRow, msgMissingProtectedPrefixes(), valNotConfigured)
	}

	if conflict := allowed.Overlap(protected); conflict != nil {
		return e.overlapIssue(prefixRow, conflict)
	}

	// 2. Evaluate Asset Facts
	return e.assetExposure(prefixRow, protected)
}

func newPrefixExposureRow(t *asset.ExposureLifecycle, ctl *policy.ControlDefinition) evaluation.ResourceCheck {
	// Defensive nil guards: t.Asset() and ctl.ID would otherwise panic
	// on a hand-built caller that forgot to wire either argument. The
	// strategy's Evaluate already short-circuits the nil case, but
	// the helper is exported within-package and a future caller path
	// could miss the upstream check; failing soft with an empty
	// ResourceCheck keeps the engine's invariant that "the helper
	// never panics" intact.
	if t == nil || ctl == nil {
		return evaluation.ResourceCheck{}
	}
	resType := t.Asset().Type
	return evaluation.ResourceCheck{
		ControlID:       ctl.ID,
		AssetID:         t.ID(),
		AssetType:       resType,
		AssetDomain:     resType.Domain(),
		Verdict:         evaluation.VerdictPass,
		Confidence:      evaluation.ConfidenceHigh,
		ConfidenceBasis: evaluation.BasisPolicy,
	}
}

func (e *prefixEvaluator) assetExposure(
	row evaluation.ResourceCheck,
	protected policy.PrefixSet,
) (evaluation.ResourceCheck, []*evaluation.Finding) {
	facts := exposure.SummarizeAccess(e.lifecycle.Asset().Properties)

	// All exposed prefixes go into one finding: findings share the
	// control+asset finding ID and the collector keeps one per ID, so a
	// finding per prefix silently dropped every prefix but the first.
	var reasons []string
	var misconfigs []policy.Misconfiguration
	for _, prefix := range protected.Prefixes() {
		exposureResult := facts.CheckExposure(prefix)
		if exposureResult.Inconclusive {
			row.Verdict = evaluation.VerdictInconclusive
			row.Reason = fmt.Sprintf("public read access to protected prefix %q could not be determined from the snapshot", prefix)
			continue
		}
		if !exposureResult.Exposed {
			continue
		}

		evidence := exposureResult.String()
		reasons = append(reasons, fmt.Sprintf("Protected prefix %q is publicly readable via %s.", prefix, evidence))
		misconfigs = append(misconfigs,
			policy.Misconfiguration{Property: predicate.NewFieldPath(propExposureSource), ActualValue: evidence, Operator: predicate.OpEq, UnsafeValue: evidence},
			policy.Misconfiguration{Property: predicate.NewFieldPath(propProtectedPrefix), ActualValue: string(prefix), Operator: predicate.OpEq, UnsafeValue: string(prefix)},
		)
	}
	if len(reasons) == 0 {
		if row.IsPass() {
			row.Reason = "no protected prefix is publicly readable"
		}
		return row, nil
	}

	f := NewFinding(e.ctl, e.lifecycle, FindingContext{
		Reason:     strings.Join(reasons, " "),
		Misconfigs: misconfigs,
	})
	// NewFinding returns nil when the underlying control/lifecycle is
	// nil — newBaseFinding's contract since the zero-finding fix.
	if f == nil {
		return row, nil
	}
	row.Verdict = evaluation.VerdictViolation
	return row, []*evaluation.Finding{f}
}

// --- Configuration Error Helpers ---

func (e *prefixEvaluator) configIssue(
	row evaluation.ResourceCheck,
	why string,
	reasonCode string,
) (evaluation.ResourceCheck, []*evaluation.Finding) {
	row.Verdict = evaluation.VerdictViolation
	f := NewFinding(e.ctl, e.lifecycle, FindingContext{
		Reason: why,
		Misconfigs: []policy.Misconfiguration{
			{Property: predicate.NewFieldPath(propExposureSource), ActualValue: reasonCode, Operator: predicate.OpEq, UnsafeValue: reasonCode},
		},
	})
	if f == nil {
		// nil control/lifecycle wiring — return the verdict without
		// a finding rather than panicking on the deref below.
		return row, nil
	}
	return row, []*evaluation.Finding{f}
}

func (e *prefixEvaluator) overlapIssue(
	row evaluation.ResourceCheck,
	c *policy.PrefixConflict,
) (evaluation.ResourceCheck, []*evaluation.Finding) {
	row.Verdict = evaluation.VerdictViolation
	f := NewFinding(e.ctl, e.lifecycle, FindingContext{
		Reason: fmt.Sprintf("Protected prefix %q overlaps with allowed prefix %q (config_overlap).", c.Protected, c.Allowed),
		Misconfigs: []policy.Misconfiguration{
			{Property: predicate.NewFieldPath(propExposureSource), ActualValue: valConfigOverlap, Operator: predicate.OpEq, UnsafeValue: valConfigOverlap},
			{Property: predicate.NewFieldPath("overlap_with"), ActualValue: string(c.Allowed), Operator: predicate.OpEq, UnsafeValue: string(c.Allowed)},
			{Property: predicate.NewFieldPath(propProtectedPrefix), ActualValue: string(c.Protected), Operator: predicate.OpEq, UnsafeValue: string(c.Protected)},
		},
	})
	if f == nil {
		return row, nil
	}
	return row, []*evaluation.Finding{f}
}

func prefixExposureSets(ctl *policy.ControlDefinition) (allowed, protected policy.PrefixSet) {
	p := ctl.ExposurePrefixes()
	return p.AllowedPublicPrefixes, p.ProtectedPrefixes
}

func msgMissingProtectedPrefixes() string {
	return "No protected prefixes configured. Add protected_prefixes to control params to enable detection."
}
