// Package trace defines the Logic Trace model — a structured audit trail
// that records how the safety engine arrived at every compliance verdict.
//
// A LogicTrace contains one Assessment per control×asset pairing. Each
// Assessment records the ordered steps the engine took (predicate evaluation,
// threshold check, coverage analysis) with inputs and results at each stage.
// This gives security researchers a "Proof of Pass" — not just why something
// failed, but why it was considered compliant.
package trace

import (
	"time"

	"github.com/sufield/stave/internal/core/kernel"
)

// SchemaVersion is the current version of the trace output format.
const SchemaVersion = "trace.v0.1"

// LogicTrace is the top-level audit trail for an evaluation run.
type LogicTrace struct {
	SchemaVersion string            `json:"schema_version"`
	RunID         string            `json:"run_id"`
	GeneratedAt   time.Time         `json:"generated_at"`
	StaveVersion  string            `json:"stave_version"`
	InputHashes   map[string]string `json:"input_hashes,omitempty"`
	Assessments   []Assessment      `json:"assessments"`
	Summary       Summary           `json:"summary"`
}

// Verdict is the typed outcome string an Assessment carries.
// Closed at the type level so callers stop comparing raw strings.
type Verdict string

// Recognised assessment verdicts.
const (
	VerdictViolation    Verdict = "VIOLATION"
	VerdictPass         Verdict = "PASS"
	VerdictSkipped      Verdict = "SKIPPED"
	VerdictInconclusive Verdict = "INCONCLUSIVE"
	// VerdictNotApplicable is a control that names no asset type and whose
	// fields the asset lacks. The report omits such a check.
	VerdictNotApplicable Verdict = "NOT_APPLICABLE"
	// VerdictWithinLimit is an asset that is unsafe now, but still inside the
	// control's time limit. It is no violation yet, and no pass.
	VerdictWithinLimit Verdict = "WITHIN_LIMIT"
	// VerdictMarker is a marker control that found its fact. A marker is no
	// violation: the report lists it under marker_findings.
	VerdictMarker Verdict = "MARKER"
)

// Assessment records the reasoning chain for a single control×asset evaluation.
type Assessment struct {
	ResourceID string  `json:"resource_id"`
	PolicyID   string  `json:"policy_id"`
	Verdict    Verdict `json:"verdict"`
	Confidence string  `json:"confidence"`
	Steps      []Step  `json:"steps"`
	FindingID  string  `json:"finding_id,omitempty"`
}

// IsViolation reports whether the assessment verdict is a violation.
func (a *Assessment) IsViolation() bool { return a != nil && a.Verdict == VerdictViolation }

// IsPass reports whether the assessment verdict is a pass.
func (a *Assessment) IsPass() bool { return a != nil && a.Verdict == VerdictPass }

// IsSkipped reports whether the assessment was skipped (not run).
func (a *Assessment) IsSkipped() bool { return a != nil && a.Verdict == VerdictSkipped }

// IsInconclusive reports whether the check could not decide.
func (a *Assessment) IsInconclusive() bool {
	return a != nil && a.Verdict == VerdictInconclusive
}

// Step records a single decision point in the evaluation reasoning chain.
// Input captures what the engine examined; Result captures what it concluded.
type Step struct {
	Name       string `json:"name"`
	Input      any    `json:"input,omitempty"`
	Result     any    `json:"result,omitempty"`
	DurationUS int64  `json:"duration_us,omitempty"`
}

// Condition is one comparison of the control with the value that it read.
// The keys are those of a finding's reasoning_trace.
type Condition struct {
	Field         string `json:"field"`
	Operator      string `json:"operator"`
	ExpectedField string `json:"expected_field,omitempty"` // the field that a cross-field operator compares with
	ExpectedValue any    `json:"expected_value,omitempty"`
	ObservedValue any    `json:"observed_value,omitempty"`
	Missing       bool   `json:"missing,omitempty"`
}

// Summary provides aggregate counts for the trace output.
type Summary struct {
	TotalAssessments int `json:"total_assessments"`
	Violations       int `json:"violations"`
	Passes           int `json:"passes"`
	Skipped          int `json:"skipped"`
	Inconclusive     int `json:"inconclusive"`
	Markers          int `json:"markers"`
	NotApplicable    int `json:"not_applicable"`
	WithinLimit      int `json:"within_limit"`
}

// ComputeSummary derives summary counts from the assessment list.
// Uses the typed-verdict predicates on each Assessment so a future
// verdict-vocabulary change is one edit on the type, not a sweep
// through every counter.
func ComputeSummary(assessments []Assessment) Summary {
	var s Summary
	s.TotalAssessments = len(assessments)
	for i := range assessments {
		a := &assessments[i]
		switch {
		case a.IsViolation():
			s.Violations++
		case a.IsPass():
			s.Passes++
		case a.IsSkipped():
			s.Skipped++
		case a.IsInconclusive():
			s.Inconclusive++
		case a.Verdict == VerdictMarker:
			s.Markers++
		case a.Verdict == VerdictNotApplicable:
			s.NotApplicable++
		case a.Verdict == VerdictWithinLimit:
			s.WithinLimit++
		}
	}
	return s
}

// Sanitize masks the asset IDs, the exemption rules that name them, and the
// values read from the assets.
func (t *LogicTrace) Sanitize(s kernel.Sanitizer) {
	for i := range t.Assessments {
		a := &t.Assessments[i]
		a.ResourceID = s.ID(a.ResourceID)
		if a.FindingID != "" {
			a.FindingID = s.ID(a.FindingID) // a hash of the asset ID
		}
		for j := range a.Steps {
			if conditions, ok := a.Steps[j].Input.([]Condition); ok {
				for k := range conditions {
					c := &conditions[k]
					c.ObservedValue = kernel.SanitizeValue(c.ObservedValue, s)
					if c.ExpectedField != "" {
						c.ExpectedValue = kernel.SanitizeValue(c.ExpectedValue, s)
					}
				}
			}
			if a.Steps[j].Name == "exemption_check" {
				a.Steps[j].Input = kernel.SanitizeValue(a.Steps[j].Input, s)
				a.Steps[j].Result = kernel.SanitizeValue(a.Steps[j].Result, s)
			}
		}
	}
}
