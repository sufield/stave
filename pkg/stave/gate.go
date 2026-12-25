package stave

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	artifact "github.com/sufield/stave/internal/adapters/artifacts"
	stavecel "github.com/sufield/stave/internal/adapters/cel"
	"github.com/sufield/stave/internal/adapters/observations"
	infragate "github.com/sufield/stave/internal/app/gate"
	"github.com/sufield/stave/internal/core/evaluation"
	"github.com/sufield/stave/internal/core/kernel"
	"github.com/sufield/stave/internal/core/ports"
	"github.com/sufield/stave/internal/core/report"
	"github.com/sufield/stave/internal/platform/fsutil"
)

type (
	// Clock supplies the evaluation time.
	Clock = ports.Clock
	// Sanitizer rewrites infrastructure identifiers for safe sharing.
	Sanitizer = kernel.Sanitizer
)

// GatePolicy selects the CI failure rule the gate enforces.
// Mirrored as string constants so library callers don't have to
// import the underlying internal/app/config package.
type GatePolicy string

// Gate policy constants. Wire-compatible with the engine's policy
// strings — passed through gate.Evaluate untouched.
const (
	// GateFailOnAnyViolation fails when the evaluation has any findings.
	GateFailOnAnyViolation GatePolicy = GatePolicy(infragate.PolicyAny)

	// GateFailOnNewViolation fails when current findings include any
	// not present in the baseline.
	GateFailOnNewViolation GatePolicy = GatePolicy(infragate.PolicyNew)

	// GateFailOnOverdueUpcoming fails when the controls + observations
	// would surface any upcoming actions whose deadline has passed.
	GateFailOnOverdueUpcoming GatePolicy = GatePolicy(infragate.PolicyOverdue)
)

// GateConfig parameterizes a [Gate] call.
//
// Different policies need different inputs:
//   - GateFailOnAnyViolation: EvaluationPath or Evaluation
//   - GateFailOnNewViolation: EvaluationPath or Evaluation, + BaselinePath
//   - GateFailOnOverdueUpcoming: ControlsDir + ObservationsDir + MaxUnsafe
//
// Now overrides the wall clock for reproducible runs / tests; zero
// uses the real clock. Sanitizer is optional — when nil, baseline
// comparison sees raw IDs.
type GateConfig struct {
	Policy         GatePolicy
	EvaluationPath string
	// Evaluation, when set, is read instead of EvaluationPath: an
	// evaluation JSON the caller already holds (stdin, a buffer). It is
	// checked against the same strict schema as a file.
	Evaluation   io.Reader
	BaselinePath string
	ControlsDir  string
	// Controls, when set, is the control set for the overdue policy and
	// ControlsDir only names it in the result.
	Controls        []ControlDefinition
	ObservationsDir string
	MaxUnsafe       time.Duration
	EvalTime        time.Time
	Sanitizer       kernel.Sanitizer
}

// GateResult is the outcome of a [Gate] call.
type GateResult struct {
	// Policy echoes the policy that was evaluated.
	Policy GatePolicy

	// Passed is true when the policy allowed the change.
	Passed bool

	// Reason is the short human-readable explanation, suitable for
	// CI output. Always populated.
	Reason string

	// CheckedAt is the wall-clock (or Now-overridden) time the gate
	// ran.
	CheckedAt time.Time

	// CurrentViolations is the count of findings in the evaluation
	// artifact (any/new policies) or 0 (overdue policy).
	CurrentViolations int

	// NewViolations is the count of findings not present in the
	// baseline. Only set under GateFailOnNewViolation.
	NewViolations int

	// OverdueCount is the number of upcoming actions whose deadline
	// has passed. Only set under GateFailOnOverdueUpcoming.
	OverdueCount int

	// Indeterminate is non-zero when the gate failed only because the
	// evaluation has indeterminate results (data missing) and no
	// findings. The CLI exits 5 for it, as stave apply does.
	Indeterminate int
}

// IsIndeterminate reports whether the gate failed only on indeterminate
// results: nothing unsafe was found, but safety is not proven.
func (r *GateResult) IsIndeterminate() bool {
	return r != nil && !r.Passed && r.Indeterminate > 0
}

// PassLabel returns the canonical "PASS" / "FAIL" string used by CLI
// renderers. Centralised so cmd/enforce/gate doesn't open-code the
// ternary at every render site.
func (r *GateResult) PassLabel() string {
	if r.Passed {
		return "PASS"
	}
	if r.IsIndeterminate() {
		return "INDETERMINATE"
	}
	return "FAIL"
}

// Gate enforces a CI failure policy and returns the gate result.
// Wires the same FindingsCounter / BaselineComparer / OverdueCounter
// adapters the CLI uses, so library and CLI agree on every verdict.
//
// Tests that want determinism set GateConfig.EvalTime and pre-place
// fixtures at the path inputs.
func Gate(ctx context.Context, cfg GateConfig) (*GateResult, error) {
	if cfg.Policy == "" {
		return nil, errors.New("stave.Gate: GateConfig.Policy is required")
	}

	// Strict schema: the gate must not read a forged or truncated
	// evaluation file as "no findings" and pass.
	loader := artifact.NewStrictLoader()
	loadEvaluation := loader.Evaluation
	if cfg.Evaluation != nil {
		data, err := fsutil.LimitedReadAll(cfg.Evaluation, "evaluation")
		if err != nil {
			return nil, fmt.Errorf("stave.Gate: read evaluation: %w", err)
		}
		cfg.EvaluationPath = "stdin"
		loadEvaluation = func(ctx context.Context, _ string) (*report.Assessment, error) {
			return loader.EvaluationBytes(ctx, data, "stdin")
		}
	}

	findingsCounter, err := infragate.NewFindingsCounter(loadEvaluation)
	if err != nil {
		return nil, fmt.Errorf("stave.Gate: wire findings counter: %w", err)
	}
	baselineComparer, err := infragate.NewBaselineComparer(
		cfg.Sanitizer,
		loadEvaluation,
		loader.Baseline,
		func(san kernel.Sanitizer, baseEntries, current []evaluation.BaselineEntry) infragate.BaselineComparisonResult {
			bc := artifact.CompareAgainstBaseline(san, baseEntries, current)
			return infragate.BaselineComparisonResult{
				Current:    bc.Current,
				Comparison: bc.Comparison,
			}
		},
	)
	if err != nil {
		return nil, fmt.Errorf("stave.Gate: wire baseline comparer: %w", err)
	}
	overdueCounter, err := infragate.NewOverdueCounter(
		func(ctx context.Context, obsDir, ctlDir string) (infragate.Assets, error) {
			return loadAssetsForGate(ctx, obsDir, ctlDir, cfg.Controls)
		},
		stavecel.NewPredicateEval,
	)
	if err != nil {
		return nil, fmt.Errorf("stave.Gate: wire overdue counter: %w", err)
	}

	req := infragate.EvaluateRequest{
		Policy:            infragate.Policy(cfg.Policy),
		EvaluationPath:    cfg.EvaluationPath,
		BaselinePath:      cfg.BaselinePath,
		ControlsDir:       cfg.ControlsDir,
		ObservationsDir:   cfg.ObservationsDir,
		MaxUnsafeDuration: cfg.MaxUnsafe,
	}
	if !cfg.EvalTime.IsZero() {
		now := cfg.EvalTime
		req.EvalTime = &now
	}
	deps := infragate.EvaluateDeps{
		FindingsCounter:  findingsCounter,
		BaselineComparer: baselineComparer,
		OverdueCounter:   overdueCounter,
		// Same loader: an indeterminate-only evaluation does not pass.
		IndeterminateCounter: findingsCounter,
		Clock:                ports.RealClock{},
	}
	resp, err := infragate.Evaluate(ctx, req, deps)
	if err != nil {
		return nil, fmt.Errorf("gate: %w", err)
	}
	return &GateResult{
		Policy:            GatePolicy(resp.Policy),
		Passed:            resp.Passed,
		Reason:            resp.Reason,
		CheckedAt:         resp.CheckedAt,
		CurrentViolations: resp.CurrentViolations,
		NewViolations:     resp.NewViolations,
		OverdueCount:      resp.OverdueUpcoming,
		Indeterminate:     resp.Indeterminate,
	}, nil
}

// loadAssetsForGate loads observations and controls for the
// overdue-counter policy. Wraps the snapshot + control loaders the
// engine uses so cmd/enforce/gate and pkg/stave.Gate agree on what
// "loaded assets" means.
func loadAssetsForGate(ctx context.Context, obsDir, ctlDir string, preloaded []ControlDefinition) (infragate.Assets, error) {
	controls := preloaded
	if controls == nil {
		var err error
		if controls, err = loadControlsOrBuiltin(ctx, ctlDir); err != nil {
			return infragate.Assets{}, fmt.Errorf("load controls: %w", err)
		}
	}

	obsLoader := observations.NewObservationLoader()
	obsResult, err := obsLoader.LoadSnapshots(ctx, obsDir)
	if err != nil {
		return infragate.Assets{}, fmt.Errorf("load observations: %w", err)
	}

	return infragate.Assets{
		Snapshots: obsResult.Snapshots,
		Controls:  controls,
	}, nil
}
