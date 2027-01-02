package stave

import (
	"cmp"
	"context"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"strings"
	"time"

	artifact "github.com/sufield/stave/internal/adapters/artifacts"
	"github.com/sufield/stave/internal/adapters/controls/controlset"
	infragate "github.com/sufield/stave/internal/app/gate"
	"github.com/sufield/stave/internal/core/evaluation"
	"github.com/sufield/stave/internal/core/kernel"
	"github.com/sufield/stave/internal/core/ports"
	"github.com/sufield/stave/internal/core/report"
	"github.com/sufield/stave/internal/facade/applycore"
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

	// GateFailOnOverdueUpcoming fails when an asset has been unsafe for
	// longer than its limit: the control's own, else MaxUnsafe. Undecided
	// controls are never overdue, but keep the gate from passing.
	GateFailOnOverdueUpcoming GatePolicy = GatePolicy(infragate.PolicyOverdue)
)

// GateConfig parameterizes a [Gate] call.
//
// Different policies need different inputs:
//   - GateFailOnAnyViolation: EvaluationPath or Evaluation
//   - GateFailOnNewViolation: EvaluationPath or Evaluation, + BaselinePath
//   - GateFailOnOverdueUpcoming: ControlsDir or ControlSources + ObservationsDir + MaxUnsafe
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
	// ControlSources lists where the overdue policy's controls come from,
	// as in [Config]. Setting ControlsDir too is an error.
	ControlSources []string
	// Controls, when set, is the control set for the overdue policy.
	// ControlsDir or ControlSources then only names it in the report;
	// nothing is loaded from there.
	Controls []ControlDefinition
	// ExcludedControls are left out of the overdue policy's controls, and
	// [GateResult.NotChecked] names them.
	ExcludedControls []string
	ObservationsDir  string
	// MaxUnsafe is how long an asset may stay unsafe under the overdue
	// policy, for controls without their own limit. Zero allows no
	// time; unlike [Config], there is no default.
	MaxUnsafe time.Duration
	// ExemptionRules, AcknowledgmentRules and ExceptionRules are the
	// accepted risks the overdue policy leaves out, as in [Config]. The
	// other policies read them from the evaluation.
	ExemptionRules      *ExemptionConfig
	AcknowledgmentRules *AcknowledgmentConfig
	ExceptionRules      *ExceptionConfig
	EvalTime            time.Time
	// CacheDir is where the overdue policy caches its report, as in
	// [Config]. Empty means no cache.
	CacheDir  string
	Sanitizer kernel.Sanitizer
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

	// UnevaluatedAssets is the number of assets no control evaluates, so
	// the verdict says nothing about them. It does not change the verdict.
	UnevaluatedAssets int

	// NotChecked says which controls didn't run, one line each, so the
	// verdict says nothing about them. It does not change the verdict.
	NotChecked []string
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
		return nil, fmt.Errorf("stave.Gate: GateConfig.Policy is not set: %w", ErrInvalidInput)
	}
	if cfg.Policy == GateFailOnOverdueUpcoming { // the only one that evaluates
		err := cmp.Or(checkMaxUnsafe(cfg.MaxUnsafe), checkSnapshotsDir("ObservationsDir", cfg.ObservationsDir))
		if err != nil {
			return nil, fmt.Errorf("stave.Gate: %w", err)
		}
	}

	controls, err := controlSpec(cfg.ControlsDir, cfg.ControlSources)
	if err != nil {
		return nil, fmt.Errorf("stave.Gate: %w", err)
	}

	controls.Exclude = cfg.ExcludedControls

	// Strict schema: the gate must not read a forged or truncated
	// evaluation file as "no findings" and pass.
	loader := artifact.NewStrictLoader()
	loadEvaluation := loader.Evaluation
	if cfg.Evaluation != nil {
		data, readErr := fsutil.LimitedReadAll(cfg.Evaluation, "evaluation")
		if readErr != nil {
			return nil, fmt.Errorf("stave.Gate: read evaluation: %w", readErr)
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
	req := infragate.EvaluateRequest{
		Policy:            infragate.Policy(cfg.Policy),
		EvaluationPath:    cfg.EvaluationPath,
		BaselinePath:      cfg.BaselinePath,
		ControlsDir:       controls.Path(),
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
		OverdueCounter:   overdueCounter{cfg, controls},
		// Same loader: an indeterminate-only evaluation does not pass.
		IndeterminateCounter: findingsCounter,
		Clock:                ports.RealClock{},
	}
	resp, err := infragate.Evaluate(ctx, req, deps)
	if err != nil {
		return nil, fmt.Errorf("stave.Gate: %w", err)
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
		UnevaluatedAssets: resp.UnevaluatedAssets,
		NotChecked:        resp.NotChecked,
	}, nil
}

// overdueCounter runs the assessment stave.Apply runs, so the gate and
// apply agree on what is unsafe, undecided or accepted.
type overdueCounter struct {
	cfg      GateConfig
	controls controlset.Spec
}

// controlFolders names the folders of spec without their path, as a report does,
// or returns "" when the built-in controls are among the sources.
func controlFolders(spec controlset.Spec) string {
	if len(spec.Sources) == 0 || slices.Contains(spec.Sources, controlset.Builtin) {
		return ""
	}
	names := spec.Dirs()
	for i := range names {
		names[i] = filepath.Base(names[i])
	}
	return strings.Join(names, ",")
}

func (o overdueCounter) CountOverdue(ctx context.Context, maxUnsafe time.Duration, now time.Time) (infragate.OverdueCounts, error) {
	r, err := applycore.Run(ctx, applycore.Inputs{
		SnapshotsDir:        o.cfg.ObservationsDir,
		Controls:            o.controls,
		LoadedControls:      o.cfg.Controls,
		MaxUnsafe:           maxUnsafe,
		EvalTime:            now,
		ExemptionRules:      o.cfg.ExemptionRules,
		AcknowledgmentRules: o.cfg.AcknowledgmentRules,
		ExceptionRules:      o.cfg.ExceptionRules,
		CacheDir:            o.cfg.CacheDir,
		SkipChains:          true, // chains don't change what is overdue
	})
	if err != nil {
		return infragate.OverdueCounts{}, err //nolint:wrapcheck // Evaluate adds the context
	}
	return infragate.OverdueCounts{
		Overdue:       r.Report.RiskSignals.CountOverdue(),
		Indeterminate: len(r.Report.IndeterminateFindings),
		Unevaluated:   len(r.Report.UnevaluatedAssets),
		NotChecked:    report.NotChecked(r.Report.Scope, controlFolders(o.controls)),
	}, nil
}
