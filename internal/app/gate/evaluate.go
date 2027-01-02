// Package gate hosts the gate-style use cases the CLI runs to
// answer "is the current state acceptable?" — overdue counts,
// baseline comparisons, and similar yes/no questions on assessment
// state.
package gate

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/sufield/stave/internal/core/ports"
)

// Policy represents a CI gate failure policy rule.
type Policy string

const (
	PolicyAny     Policy = "fail_on_any_violation"
	PolicyNew     Policy = "fail_on_new_violation"
	PolicyOverdue Policy = "fail_on_overdue_upcoming"

	policyAny     = PolicyAny
	policyNew     = PolicyNew
	policyOverdue = PolicyOverdue
)

// String returns the raw string value of the policy.
func (p Policy) String() string {
	return string(p)
}

// IsValid reports whether the policy is a recognized gate policy.
func (p Policy) IsValid() bool {
	switch p {
	case PolicyAny, PolicyNew, PolicyOverdue:
		return true
	default:
		return false
	}
}

// IsAny reports whether the policy fails on any finding.
func (p Policy) IsAny() bool {
	return p == PolicyAny
}

// IsNew reports whether the policy fails only on findings new compared to baseline.
func (p Policy) IsNew() bool {
	return p == PolicyNew
}

// IsOverdue reports whether the policy fails on overdue upcoming actions.
func (p Policy) IsOverdue() bool {
	return p == PolicyOverdue
}

// EvaluateRequest is the input for the CI gate evaluation.
type EvaluateRequest struct {
	Policy            Policy        `json:"policy"`
	EvaluationPath    string        `json:"evaluation_path,omitempty"`
	BaselinePath      string        `json:"baseline_path,omitempty"`
	ControlsDir       string        `json:"controls_dir,omitempty"`
	ObservationsDir   string        `json:"observations_dir,omitempty"`
	MaxUnsafeDuration time.Duration `json:"max_unsafe_duration,omitempty"`
	EvalTime          *time.Time    `json:"eval_time,omitempty"`
}

// EvaluateResponse is the output of the CI gate evaluation.
type EvaluateResponse struct {
	Policy            Policy    `json:"policy"`
	Passed            bool      `json:"pass"`
	Reason            string    `json:"reason"`
	CheckedAt         time.Time `json:"checked_at"`
	EvaluationPath    string    `json:"evaluation_path,omitempty"`
	BaselinePath      string    `json:"baseline_path,omitempty"`
	ControlsPath      string    `json:"controls_path,omitempty"`
	ObservationsPath  string    `json:"observations_path,omitempty"`
	CurrentViolations int       `json:"current_violations,omitempty"`
	NewViolations     int       `json:"new_violations,omitempty"`
	OverdueUpcoming   int       `json:"overdue_upcoming,omitempty"`
	// Indeterminate is set when the gate fails only because results are
	// indeterminate (data missing) or baseline findings are not seen: no
	// findings, but safety is not proven.
	Indeterminate int `json:"indeterminate,omitempty"`
	// UnevaluatedAssets is the number of assets no control evaluates. It
	// does not change the verdict.
	UnevaluatedAssets int `json:"unevaluated_assets"`
	// NotChecked says which controls didn't run, one line each. It does not
	// change the verdict.
	NotChecked []string `json:"not_checked,omitempty"`
}

// ViolationCounts is what the any-violation policy reads from an evaluation.
type ViolationCounts struct {
	// Violations is the larger of the single-control and the compound
	// findings, with those that the file leaves out.
	Violations int
	// Omitted is how many of them the file leaves out.
	Omitted int
	// Compound is the number of compound (chain) findings.
	Compound int
	// Unevaluated is the number of assets no control evaluates.
	Unevaluated int
	// NotChecked says which controls didn't run.
	NotChecked []string
}

// FindingsCounterPort counts violations in an evaluation artifact.
type FindingsCounterPort interface {
	CountViolations(ctx context.Context, path string) (ViolationCounts, error)
}

// BaselineCounts is the result of comparing an evaluation with a baseline.
type BaselineCounts struct {
	Current int
	New     int
	// NotSeen is the number of baseline findings whose asset is missing from
	// the newest snapshot of its collector.
	NotSeen int
	// UndecidedChains is the number of baseline chains that are gone without
	// proof that they are fixed.
	UndecidedChains int
	// Unevaluated is the number of assets no control evaluates.
	Unevaluated int
	// Note is set when compound findings count as new only because the
	// baseline records none (see evaluation.OldBaselineNote).
	Note string
	// NotChecked says which controls didn't run.
	NotChecked []string
}

// IndeterminateCounterPort counts indeterminate results (controls that
// could not be evaluated because data was missing) in an evaluation.
type IndeterminateCounterPort interface {
	CountIndeterminate(ctx context.Context, path string) (int, error)
}

// BaselineComparerPort compares evaluation findings against a baseline.
type BaselineComparerPort interface {
	CompareAgainstBaseline(ctx context.Context, evalPath, baselinePath string) (BaselineCounts, error)
}

// OverdueCounts is what the overdue policy reads from an assessment.
type OverdueCounts struct {
	// Overdue is the number of findings unsafe for longer than their limit.
	Overdue int
	// Indeterminate is the number of undecided controls (data missing).
	Indeterminate int
	// Unevaluated is the number of assets no control evaluates.
	Unevaluated int
	// NotChecked says which controls didn't run.
	NotChecked []string
}

// OverdueCounterPort counts overdue actions in a fresh assessment.
type OverdueCounterPort interface {
	CountOverdue(ctx context.Context, maxUnsafe time.Duration, now time.Time) (OverdueCounts, error)
}

// EvaluateDeps groups the port interfaces for the gate evaluation.
type EvaluateDeps struct {
	FindingsCounter  FindingsCounterPort
	BaselineComparer BaselineComparerPort
	OverdueCounter   OverdueCounterPort
	// IndeterminateCounter, when set, makes the any/new policies fail on
	// an evaluation with no findings but indeterminate results, the same
	// way stave apply exits 5 instead of 0. Missing data is not a pass.
	IndeterminateCounter IndeterminateCounterPort
	Clock                ports.Clock
}

// Evaluate enforces a CI failure policy and returns the gate result.
func Evaluate(ctx context.Context, req EvaluateRequest, deps EvaluateDeps) (EvaluateResponse, error) {
	if err := ctx.Err(); err != nil {
		return EvaluateResponse{}, fmt.Errorf("gate: %w", err)
	}

	var now time.Time
	switch {
	case req.EvalTime != nil:
		now = req.EvalTime.UTC()
	case deps.Clock != nil:
		now = deps.Clock.Now().UTC()
	default:
		now = ports.RealClock{}.Now().UTC()
	}

	switch req.Policy {
	case policyAny:
		return evaluateAny(ctx, req, deps, now)
	case policyNew:
		return evaluateNew(ctx, req, deps, now)
	case policyOverdue:
		return evaluateOverdue(ctx, req, deps, now)
	default:
		return EvaluateResponse{}, fmt.Errorf("gate: unsupported policy %q", req.Policy)
	}
}

func evaluateAny(ctx context.Context, req EvaluateRequest, deps EvaluateDeps, now time.Time) (EvaluateResponse, error) {
	if deps.FindingsCounter == nil {
		return EvaluateResponse{}, fmt.Errorf("gate: %s policy requires %s dependency", req.Policy, "FindingsCounter")
	}
	counts, err := deps.FindingsCounter.CountViolations(ctx, req.EvaluationPath)
	if err != nil {
		return EvaluateResponse{}, err //nolint:wrapcheck // names the file and carries the fix.
	}

	count := counts.Violations
	pass := count == 0 && counts.Compound == 0
	reason := fmt.Sprintf("violations=%d, compound findings=%d", count, counts.Compound)
	if counts.Omitted > 0 {
		reason += fmt.Sprintf(" (%d left out of the report)", counts.Omitted)
	}
	if pass {
		reason = "no current findings"
	}

	resp := EvaluateResponse{
		Policy:            req.Policy,
		Passed:            pass,
		Reason:            reason,
		CheckedAt:         now,
		EvaluationPath:    req.EvaluationPath,
		CurrentViolations: count,
		UnevaluatedAssets: counts.Unevaluated,
		NotChecked:        counts.NotChecked,
	}
	return blockOnIndeterminate(ctx, req, deps, resp, "findings")
}

// blockOnIndeterminate turns a passing any/new verdict into a failure
// when the evaluation has indeterminate results, so a gate never reports
// PASS for controls it could not evaluate.
func blockOnIndeterminate(ctx context.Context, req EvaluateRequest, deps EvaluateDeps, resp EvaluateResponse, noun string) (EvaluateResponse, error) {
	if !resp.Passed || deps.IndeterminateCounter == nil {
		return resp, nil
	}
	n, err := deps.IndeterminateCounter.CountIndeterminate(ctx, req.EvaluationPath)
	if err != nil {
		return EvaluateResponse{}, err //nolint:wrapcheck // names the file and carries the fix.
	}
	return withIndeterminate(resp, n, noun), nil
}

// withIndeterminate turns a pass into a failure when n results are
// indeterminate. A verdict that already failed stays as it is.
func withIndeterminate(resp EvaluateResponse, n int, noun string) EvaluateResponse {
	if !resp.Passed || n == 0 {
		return resp
	}
	resp.Passed = false
	resp.Indeterminate = n
	resp.Reason = fmt.Sprintf("no %s, but %d indeterminate results (data missing): safety not proven", noun, n)
	return resp
}

func evaluateNew(ctx context.Context, req EvaluateRequest, deps EvaluateDeps, now time.Time) (EvaluateResponse, error) {
	if deps.BaselineComparer == nil {
		return EvaluateResponse{}, fmt.Errorf("gate: %s policy requires %s dependency", req.Policy, "BaselineComparer")
	}
	bc, err := deps.BaselineComparer.CompareAgainstBaseline(ctx, req.EvaluationPath, req.BaselinePath)
	if err != nil {
		return EvaluateResponse{}, err //nolint:wrapcheck // names the file and carries the fix.
	}

	currentCount, newCount := bc.Current, bc.New
	pass := newCount == 0
	reason := fmt.Sprintf("new findings=%d", newCount)
	if pass {
		reason = "no new findings compared to baseline"
	}
	if bc.Note != "" {
		reason += "; " + bc.Note
	}

	resp := EvaluateResponse{
		Policy:            req.Policy,
		Passed:            pass,
		Reason:            reason,
		CheckedAt:         now,
		EvaluationPath:    req.EvaluationPath,
		BaselinePath:      req.BaselinePath,
		CurrentViolations: currentCount,
		NewViolations:     newCount,
		UnevaluatedAssets: bc.Unevaluated,
		NotChecked:        bc.NotChecked,
	}
	resp, err = blockOnIndeterminate(ctx, req, deps, resp, "new findings")
	if err != nil || newCount > 0 || bc.NotSeen+bc.UndecidedChains == 0 {
		return resp, err
	}
	resp.Passed = false
	var open []string
	if bc.NotSeen > 0 {
		open = append(open, fmt.Sprintf("%d baseline findings not seen (the asset is missing from the newest snapshot)", bc.NotSeen))
	}
	if n := bc.UndecidedChains; n > 0 {
		open = append(open, fmt.Sprintf("%d baseline %s undecided (stave ci baseline check says why)", n, map[bool]string{true: "chain", false: "chains"}[n == 1]))
	}
	resp.Reason = fmt.Sprintf("no new findings, but %s and %d indeterminate results (data missing): safety not proven", strings.Join(open, ", "), resp.Indeterminate)
	resp.Indeterminate += bc.NotSeen + bc.UndecidedChains
	return resp, nil
}

func evaluateOverdue(ctx context.Context, req EvaluateRequest, deps EvaluateDeps, now time.Time) (EvaluateResponse, error) {
	if deps.OverdueCounter == nil {
		return EvaluateResponse{}, fmt.Errorf("gate: %s policy requires %s dependency", req.Policy, "OverdueCounter")
	}
	counts, err := deps.OverdueCounter.CountOverdue(ctx, req.MaxUnsafeDuration, now)
	if err != nil {
		return EvaluateResponse{}, fmt.Errorf("count overdue: %w", err)
	}

	pass := counts.Overdue == 0
	reason := fmt.Sprintf("overdue upcoming actions=%d", counts.Overdue)
	if pass {
		reason = "no overdue upcoming actions"
	}

	return withIndeterminate(EvaluateResponse{
		Policy:            req.Policy,
		Passed:            pass,
		Reason:            reason,
		CheckedAt:         now,
		ControlsPath:      req.ControlsDir,
		ObservationsPath:  req.ObservationsDir,
		OverdueUpcoming:   counts.Overdue,
		UnevaluatedAssets: counts.Unevaluated,
		NotChecked:        counts.NotChecked,
	}, counts.Indeterminate, "overdue upcoming actions"), nil
}
