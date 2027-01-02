package stave

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/sufield/stave/internal/adapters/acknowledgment"
	"github.com/sufield/stave/internal/adapters/output/dto"
	policy "github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/internal/core/findings"
	"github.com/sufield/stave/internal/core/report"
	"github.com/sufield/stave/internal/platform/fsutil"
)

// LoadAssessment reads an `out.v0.1.json` evaluation output file and
// returns the public [Assessment] view. Useful for tools that consume
// previously-persisted Apply output rather than re-running evaluation
// in-process.
//
// The internal *report.Assessment is converted via
// [fromReportAssessment] so callers in `cmd/` and external library
// users see the same public shape they would from a fresh [Apply]
// call. Pair it with [DiffAssessments] to compare a saved run with a
// new one. [Assessment.NotSaved] names the fields that the file doesn't hold. An
// undecided result from a file has only its control, asset and severity.
//
// A file that leaves results out, because of a filter flag or because
// it lists only chains, is refused with [ErrInvalidInput].
func LoadAssessment(_ context.Context, path string) (*Assessment, error) {
	data, err := fsutil.ReadFileLimited(path)
	if err != nil {
		return nil, fmt.Errorf("read assessment: %w", err)
	}
	a, err := parseAssessment(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return a, nil
}

// Acceptance is what an acceptance file accepts. Its fields go into the
// [Config] fields AcknowledgmentRules, ExceptionRules and ExemptionRules; a
// nil field means that the file has no entries of that kind.
type Acceptance = acknowledgment.Acceptance

// LoadAcceptance reads the file that `stave exempt` writes, by default
// stave-acknowledgments.yaml, as `stave apply --acknowledgment-file` does.
// A finding that it accepts stays in the result: see [Finding.IsSuppressed].
func LoadAcceptance(path string) (Acceptance, error) {
	acc, err := acknowledgment.Load(path)
	if err != nil {
		return Acceptance{}, fmt.Errorf("stave.LoadAcceptance: %w", err)
	}
	return acc, nil
}

// SnapshotID returns the deterministic snapshot identifier callers
// (cmd/score's trend builder) attach to per-assessment rows:
// "snap-YYYYMMDD" derived from Run.EvalTime, or "" when the assessment
// carries no timestamp.
func (a *Assessment) SnapshotID() string {
	if a == nil || a.Run.EvalTime.IsZero() {
		return ""
	}
	return "snap-" + a.Run.EvalTime.Format("20060102")
}

// HasFindings reports whether the assessment carries at least one
// finding. Mirrors [report.Assessment.HasFindings] for the public
// type so callers don't have to len-check the slice themselves.
func (a *Assessment) HasFindings() bool {
	return a != nil && len(a.Findings) > 0
}

// HasChainFindings reports whether the assessment carries at least one compound chain finding.
func (a *Assessment) HasChainFindings() bool {
	return a != nil && len(a.ChainFindings) > 0
}

// parseAssessment decodes `stave apply --format json` output held in
// memory into the public [Assessment] view. A decode failure wraps
// [ErrInvalidInput], as does output that leaves results out.
func parseAssessment(data []byte) (*Assessment, error) {
	var internalAsmt report.Assessment
	if err := json.Unmarshal(data, &internalAsmt); err != nil {
		return nil, fmt.Errorf("parse assessment: %w: %w", err, ErrInvalidInput)
	}
	// The JSON names some values differently from the internal type.
	var wire struct {
		RiskSignals   []dto.AtRiskItemDTO    `json:"risk_signals"`
		Indeterminate []dto.IndeterminateDTO `json:"indeterminate"`
	}
	if err := json.Unmarshal(data, &wire); err != nil {
		return nil, fmt.Errorf("parse assessment: %w: %w", err, ErrInvalidInput)
	}
	for i := range wire.RiskSignals {
		w, item := &wire.RiskSignals[i], &internalAsmt.RiskSignals[i]
		item.AssetType, item.Status = w.AssetType, findings.ThresholdStatus(w.Status)
		item.DueAt, item.FirstUnsafeAt = w.DueAt, w.FirstUnsafeAt
		item.Remaining, item.Threshold = hours(w.RemainingHours), hours(w.ThresholdHours)
	}
	for i := range wire.Indeterminate {
		w := &wire.Indeterminate[i]
		severity, err := policy.ParseSeverity(w.Severity)
		if err != nil {
			return nil, fmt.Errorf("parse assessment: undecided %s: %w: %w", w.ControlID, err, ErrInvalidInput)
		}
		internalAsmt.IndeterminateFindings[i].ControlSeverity = severity
	}
	if err := internalAsmt.RequireAllResults(); err != nil {
		return nil, fmt.Errorf("%w: %w", err, ErrInvalidInput)
	}
	return fromReportAssessment(&internalAsmt), nil
}

func hours(h float64) time.Duration { return time.Duration(h * float64(time.Hour)) }
