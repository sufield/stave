package diagnosis

import (
	"time"

	"github.com/sufield/stave/internal/core/asset"
	policy "github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/internal/core/kernel"
)

// Scenario represents the category of the diagnostic result.
type Scenario string

// ScenarioExpectedNone and related constants.
const (
	// ScenarioExpectedNone constants.
	ScenarioExpectedNone      Scenario = "expected_violations_none"
	ScenarioViolationEvidence Scenario = "violation_evidence"
	ScenarioEmptyFindings     Scenario = "empty_findings"
)

// Insight represents a single diagnostic finding.
type Insight struct {
	Case     Scenario `json:"case"`
	Signal   string   `json:"signal"`
	Evidence string   `json:"evidence"`
	Action   string   `json:"action"`
	Command  string   `json:"command,omitempty"`
	AssetID  asset.ID `json:"asset_id,omitempty"`
}

// Summary records the time frame of the diagnostic input. Counts are
// left to consumers of the lists.
type Summary struct {
	TimeSpan           kernel.Duration `json:"time_span"`
	MinCapturedAt      time.Time       `json:"min_captured_at"`
	MaxCapturedAt      time.Time       `json:"max_captured_at"`
	EvaluationTime     time.Time       `json:"evaluation_time"`
	MaxUnsafeThreshold kernel.Duration `json:"max_unsafe_threshold"`
}

// Report is the top-level container for a diagnostic run.
type Report struct {
	Issues  []Insight `json:"diagnostics"`
	Summary Summary   `json:"summary"`
}

// HasIssues reports whether the diagnostic report contains any diagnostic issues.
func (r *Report) HasIssues() bool {
	return r != nil && len(r.Issues) > 0
}

// IsEmpty reports whether the diagnostic report contains no diagnostic issues.
func (r *Report) IsEmpty() bool {
	return !r.HasIssues()
}

// DiagnosticFinding is a lightweight view of an evaluation finding,
// carrying only the fields the diagnosis package needs. This avoids
// importing the evaluation package.
type DiagnosticFinding struct {
	AssetID             asset.ID         `json:"asset_id"`
	ControlID           kernel.ControlID `json:"control_id"`
	FirstUnsafeAt       time.Time        `json:"first_unsafe_at"`
	LastSeenUnsafeAt    time.Time        `json:"last_seen_unsafe_at"`
	UnsafeDurationHours float64          `json:"unsafe_duration_hours"`
	ThresholdHours      float64          `json:"threshold_hours"`
}

// UndecidedCheck is a check that the report could not decide.
type UndecidedCheck struct {
	AssetID       asset.ID
	ControlID     kernel.ControlID
	MissingFields []string
	Reason        string // set when no field is missing, such as too few snapshots
}

// Input encapsulates all data required to run a diagnosis.
type Input struct {
	Snapshots         asset.Snapshots
	Controls          []policy.ControlDefinition
	Findings          []DiagnosticFinding
	Undecided         []UndecidedCheck
	MaxUnsafeDuration time.Duration
	EvalTime          time.Time
	PredicateEval     policy.PredicateEval

	// cached summary computed at creation
	summary Summary
}

// NewInput initializes the input and pre-computes summary statistics.
// Callers should construct the Input struct literal and pass it here.
func NewInput(in Input) Input {
	in.summary = in.buildSummary()
	return in
}

// Summarize returns pre-computed metadata about the input data.
func (i *Input) Summarize() Summary {
	if i == nil {
		return Summary{}
	}
	return i.summary
}

func (i *Input) buildSummary() Summary {
	s := Summary{
		MaxUnsafeThreshold: kernel.Duration(i.MaxUnsafeDuration),
		EvaluationTime:     i.EvalTime,
	}

	if len(i.Snapshots) == 0 {
		return s
	}

	s.MinCapturedAt, s.MaxCapturedAt = i.Snapshots.TemporalBounds()
	s.TimeSpan = kernel.Duration(s.MaxCapturedAt.Sub(s.MinCapturedAt))

	return s
}
