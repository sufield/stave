package stave

import (
	"slices"
	"time"

	"github.com/sufield/stave/internal/core/evaluation/remediation"
	"github.com/sufield/stave/internal/core/report"
)

// fromReportAssessment converts a persisted *report.Assessment (the
// shape on disk after `stave apply --format json`) into the public
// *Assessment shape. Used by callers that load a prior run from disk
// and want to feed it into [Score] or other library entry points.
//
// The conversion is field-for-field; remediation.Finding's embedded
// evaluation.Finding fields are mapped through the same helpers
// buildAssessment uses for fresh Apply runs, so library and CLI
// agree on what each field means.
func fromReportAssessment(r *report.Assessment) *Assessment {
	if r == nil {
		return nil
	}

	// Coverage carries through from the source report when the
	// producer captured it. The on-disk shape stores it under
	// CoveragePosture as a *coverage.CoverageIndex (json:"-" — set
	// by the in-memory pipeline, not persisted), so a
	// fromReportAssessment caller that loaded JSON from disk gets
	// nil here and the resulting Assessment.Coverage stays zero.
	// Callers that need recomputed coverage should run
	// Apply against the original snapshots
	// instead of round-tripping through the JSON wire format.
	var coverage CoveragePosture
	if r.CoveragePosture != nil {
		coverage = *r.CoveragePosture
	}

	return &Assessment{
		SchemaVersion: string(r.SchemaVersion),
		Status:        Status(r.Status),
		Run: RunInfo{
			StaveVersion: r.Run.StaveVersion,
			EvalTime:     r.Run.EvalTime,
			// Mirror the max-unsafe threshold the engine ran against so
			// downstream consumers see the same field buildAssessment
			// sets in pkg/stave/apply.go — the previous shape dropped
			// MaxUnsafe and made fromReportAssessment non-equivalent
			// to the apply path.
			MaxUnsafe: time.Duration(r.Run.MaxUnsafeDuration),
		},
		Coverage:          coverage,
		Findings:          convertReportFindings(r.Findings),
		Issues:            append([]Issue{}, r.Issues...), // empty, never nil
		ChainFindings:     convertChainFindings(r.ChainFindings),
		UncheckedChains:   convertUncheckedChains(r.UncheckedChains),
		WithinLimit:       withinLimit(r),
		Indeterminate:     convertReportFindings(r.IndeterminateFindings),
		MarkerFindings:    convertReportFindings(r.MarkerFindings),
		UnevaluatedAssets: convertUnevaluatedAssets(r.UnevaluatedAssets),
		UndecidedMarkers:  []Finding{},
		UnlistedKinds:     append([]UnlistedKind{}, r.UnlistedKinds...), // empty, never nil
		Scope:             savedScope(r.Scope),
		NotSaved:          notSaved(r),
		ExemptedAssets:    append([]ExemptedAsset{}, r.ExemptedAssets...), // empty, never nil
		UnreadPolicies:    append([]UnreadPolicy{}, r.UnreadPolicies...),  // empty, never nil
	}
}

// notSaved names the fields that the file doesn't hold. A complete report of this
// version has every key, also for an empty list; one of an older version left
// empty lists out, so a missing key can mean both.
func notSaved(r *report.Assessment) []string {
	missing := []string{"Coverage", "SilentRiskControls", "UndecidedMarkers"}
	for field, absent := range map[string]bool{
		"ChainFindings":     r.ChainFindings == nil,
		"ExemptedAssets":    r.ExemptedAssets == nil,
		"Indeterminate":     r.IndeterminateFindings == nil,
		"Issues":            r.Issues == nil,
		"MarkerFindings":    r.MarkerFindings == nil,
		"Scope":             r.Scope == nil,
		"UncheckedChains":   r.UncheckedChains == nil,
		"UnevaluatedAssets": r.UnevaluatedAssets == nil,
		"UnlistedKinds":     r.UnlistedKinds == nil,
		"UnreadPolicies":    r.UnreadPolicies == nil,
		"WithinLimit":       r.RiskSignals == nil,
	} {
		if absent {
			missing = append(missing, field)
		}
	}
	slices.Sort(missing)
	return missing
}

// savedScope gives nil when every control ran, as [Apply] does.
func savedScope(s *Scope) *Scope {
	if s == nil || s.ControlsNotRun == 0 {
		return nil
	}
	return s
}

// withinLimit gives the risk signals without a finding.
func withinLimit(r *report.Assessment) []ThresholdItem {
	type pair struct {
		control ControlID
		asset   AssetID
	}
	reported := map[pair]bool{}
	for i := range r.Findings {
		reported[pair{r.Findings[i].ControlID, r.Findings[i].AssetID}] = true
	}
	out := []ThresholdItem{}
	for i := range r.RiskSignals {
		item := &r.RiskSignals[i]
		if !reported[pair{item.ControlID, item.AssetID}] {
			out = append(out, *item)
		}
	}
	return out
}

// convertReportFindings unwraps the remediation.Finding wrapper so
// the public Finding shape carries the embedded evaluation.Finding's
// fields directly. Reuses convertFinding from apply.go for the
// per-record mapping.
func convertReportFindings(fs []remediation.Finding) []Finding {
	if len(fs) == 0 {
		return nil
	}
	out := make([]Finding, len(fs))
	for i := range fs {
		out[i] = convertFinding(&fs[i].Finding)
		// Saved output carries the finding's remediation here; the
		// evaluation-time ControlRemediation is not serialized.
		if spec := fs[i].RemediationSpec; spec.Action != "" || spec.Description != "" || len(spec.Changes) > 0 {
			out[i].Remediation = remediationFromSpec(spec)
		}
	}
	return out
}
