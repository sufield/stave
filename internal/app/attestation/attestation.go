// Package attestation provides before/after evaluation comparison logic
// for remediation verification workflows.
package attestation

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"time"

	appeval "github.com/sufield/stave/internal/app/eval"
	"github.com/sufield/stave/internal/core/asset"
	appcontracts "github.com/sufield/stave/internal/core/contracts"
	policy "github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/internal/core/evaluation"
	"github.com/sufield/stave/internal/core/kernel"
	"github.com/sufield/stave/internal/core/ports"
	"github.com/sufield/stave/internal/core/report"
	staveversion "github.com/sufield/stave/internal/version"
)

// WorkflowDeps holds the infrastructure requirements for the attestation process.
type WorkflowDeps struct {
	LoadPolicies       func(ctx context.Context, dir string) ([]policy.ControlDefinition, error)
	NewObservationRepo func() (appcontracts.ObservationRepository, error)
	PublishAttestation func(w io.Writer, a *report.Attestation) error

	// BeginStage starts a visual progress indicator for a workflow stage.
	BeginStage func(label string) func()
}

// Request defines the parameters for a remediation attestation run.
type Request struct {
	// ChainDefs are the compound chains to detect in both states.
	ChainDefs []policy.ChainDefinition
	// KnownControlIDs: see appeval.AssessmentConfig.KnownControlIDs.
	KnownControlIDs []kernel.ControlID
	BaselineSource  string
	TargetSource    string
	PolicySource    string
	SLAThreshold    time.Duration
	Clock           ports.Clock
	Quiet           bool
	Sanitizer       kernel.Sanitizer
	Stdout          io.Writer
	PredicateEval   policy.PredicateEval
}

// ErrUnproven means that no finding remains, but for some it isn't known
// whether they were fixed: the asset wasn't seen, or a field is missing.
var ErrUnproven = errors.New("some findings are not seen or undecided")

// PerformAttestation executes the baseline-vs-target comparison to verify remediation.
func PerformAttestation(ctx context.Context, deps WorkflowDeps, req Request) error {
	beginStage := deps.BeginStage
	if beginStage == nil {
		beginStage = func(string) func() { return func() {} }
	}

	// 1. Load security policies
	controls, err := deps.LoadPolicies(ctx, req.PolicySource)
	if err != nil {
		return err
	}
	if len(controls) == 0 {
		return fmt.Errorf("%w: no controls found in %s", appeval.ErrNoControls, req.PolicySource)
	}

	// 2. Conduct assessments
	baseline, err := executeStage(beginStage, "analyzing baseline snapshots", func() (assessmentState, error) {
		return conductAssessment(ctx, deps, req, controls, req.BaselineSource, nil)
	})
	if err != nil {
		return fmt.Errorf("baseline assessment failed: %w", err)
	}

	target, err := executeStage(beginStage, "analyzing target snapshots", func() (assessmentState, error) {
		return conductAssessment(ctx, deps, req, controls, req.TargetSource, baseline.snapshots)
	})
	if err != nil {
		return fmt.Errorf("target assessment failed: %w", err)
	}

	clock := req.Clock
	if clock == nil {
		clock = ports.RealClock{}
	}
	evalTime := clock.Now()

	// 3. Compare states
	comparison, err := Compare(CompareRequest{
		Baseline:          baseline.report,
		Target:            target.report,
		Unseen:            unseenIn(target, baseline),
		BaselineSnapshots: SnapshotCount(len(baseline.snapshots)),
		TargetSnapshots:   SnapshotCount(len(target.snapshots)),
		SLAThreshold:      req.SLAThreshold,
		EvalTime:          evalTime,
		Sanitizer:         req.Sanitizer,
	})
	if err != nil {
		return err
	}

	// 4. Publish the attestation report
	if err := deps.PublishAttestation(req.Stdout, comparison.Attestation); err != nil {
		return fmt.Errorf("failed to write attestation report: %w", err)
	}

	return evaluateSuccess(comparison)
}

// --- Internal ---

type assessmentState struct {
	report    *evaluation.ComplianceReport
	snapshots []asset.Snapshot
}

// unseenIn returns the assets that target didn't see, and when each was last
// seen, there or in baseline.
func unseenIn(target, baseline assessmentState) map[asset.ID]time.Time {
	unseen := asset.Snapshots(slices.Concat(target.snapshots, baseline.snapshots)).LastSeen()
	for _, a := range target.report.Assets {
		if !a.NotSeen {
			delete(unseen, a.AssetID)
		}
	}
	return unseen
}

func conductAssessment(ctx context.Context, deps WorkflowDeps, req Request, controls []policy.ControlDefinition, src string, earlier []asset.Snapshot) (assessmentState, error) {
	loader, err := deps.NewObservationRepo()
	if err != nil {
		return assessmentState{}, err
	}

	res, snapshots, err := appeval.RunDirectoryEvaluation(ctx, appeval.DirectoryEvaluationRequest{
		ObservationsDir:   src,
		Earlier:           earlier,
		Controls:          controls,
		MaxUnsafeDuration: req.SLAThreshold,
		Clock:             req.Clock,
		StaveVersion:      staveversion.String,
		ObservationLoader: loader,
		CELEvaluator:      req.PredicateEval,
		ChainDefs:         req.ChainDefs,
		KnownControlIDs:   req.KnownControlIDs,
	})
	if err != nil {
		return assessmentState{}, fmt.Errorf("run directory evaluation: %w", err)
	}
	return assessmentState{report: res, snapshots: snapshots}, nil
}

func evaluateSuccess(outcome CompareResult) error {
	switch {
	case outcome.HasViolations():
		return appcontracts.ErrViolationsFound
	case outcome.HasUnproven():
		return ErrUnproven
	}
	return nil
}

func executeStage[T any](beginStage func(string) func(), label string, fn func() (T, error)) (T, error) {
	done := beginStage(label)
	res, err := fn()
	done()
	return res, err
}
