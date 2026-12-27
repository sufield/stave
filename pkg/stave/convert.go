package stave

import (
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
	// buildAssessment / cliapi.Apply against the original controls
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
		Coverage:        coverage,
		Findings:        convertReportFindings(r.Findings),
		Issues:          r.Issues,
		ChainFindings:   convertChainFindings(r.ChainFindings),
		UncheckedChains: convertUncheckedChains(r.UncheckedChains),
	}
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
