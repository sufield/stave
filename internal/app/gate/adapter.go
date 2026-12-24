package gate

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/sufield/stave/internal/core/asset"
	appcontracts "github.com/sufield/stave/internal/core/contracts"
	policy "github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/internal/core/evaluation"
	"github.com/sufield/stave/internal/core/kernel"
	"github.com/sufield/stave/internal/core/report"
)

// EvaluationLoaderFunc loads a safety envelope evaluation from a path.
type EvaluationLoaderFunc func(ctx context.Context, path string) (*report.Assessment, error)

// BaselineLoaderFunc loads a baseline from a path.
type BaselineLoaderFunc func(ctx context.Context, path string, expectedKind kernel.OutputKind) (*evaluation.Baseline, error)

// BaselineCompareFunc compares baseline entries against the current entries.
type BaselineCompareFunc func(san kernel.Sanitizer, baseEntries, current []evaluation.BaselineEntry) BaselineComparisonResult

// BaselineEntries is a domain collection of evaluation.BaselineEntry items with query methods.
type BaselineEntries []evaluation.BaselineEntry

// Len returns the number of baseline entries in the collection.
func (be BaselineEntries) Len() int {
	return len(be)
}

// BaselineComparisonResult mirrors the result type from cmd/enforce/artifact
// to avoid the import.
type BaselineComparisonResult struct {
	Current    BaselineEntries
	Comparison evaluation.BaselineComparisonResult
}

// AssetLoaderFunc loads observations and controls concurrently.
type AssetLoaderFunc func(ctx context.Context, obsDir, ctlDir string) (Assets, error)

// CELEvaluatorFactory creates a CEL predicate evaluator.
type CELEvaluatorFactory func() (policy.PredicateEval, error)

// Assets represents the data loaded for an evaluation.
type Assets struct {
	Snapshots []asset.Snapshot
	Controls  []policy.ControlDefinition
}

// FindingsCounter counts findings from a persisted evaluation artifact.
type FindingsCounter struct {
	loadEvaluation EvaluationLoaderFunc
}

// NewFindingsCounter constructs a FindingsCounter. Returns an error
// when loader is nil so a misconfigured wiring is caught at startup
// rather than panicking on first use.
func NewFindingsCounter(loader EvaluationLoaderFunc) (*FindingsCounter, error) {
	if loader == nil {
		return nil, errors.New("gate.NewFindingsCounter: loader is nil")
	}
	return &FindingsCounter{loadEvaluation: loader}, nil
}

// CountViolations loads an evaluation and returns its violation count (the
// larger of summary.violations and the listed findings, compound included)
// and its compound-finding count. Compound-only output lists no
// single-control findings, so counting only the findings list would pass it.
func (f *FindingsCounter) CountViolations(ctx context.Context, path string) (ViolationCounts, error) {
	eval, err := f.loadEvaluation(ctx, path)
	if err != nil {
		return ViolationCounts{}, err
	}
	return ViolationCounts{Violations: eval.ViolationCount(), Compound: len(eval.ChainFindings)}, nil
}

// CountIndeterminate loads an evaluation and returns how many results are
// indeterminate (data missing).
func (f *FindingsCounter) CountIndeterminate(ctx context.Context, path string) (int, error) {
	eval, err := f.loadEvaluation(ctx, path)
	if err != nil {
		return 0, err
	}
	return len(eval.IndeterminateFindings), nil
}

// BaselineComparer compares an evaluation against a baseline artifact.
type BaselineComparer struct {
	sanitizer      kernel.Sanitizer
	loadEvaluation EvaluationLoaderFunc
	loadBaseline   BaselineLoaderFunc
	compare        BaselineCompareFunc
}

// NewBaselineComparer constructs a BaselineComparer. The three
// loader/comparator deps are required; san may be nil — the compare
// function decides what nil means (typically: no sanitization).
func NewBaselineComparer(
	san kernel.Sanitizer,
	loadEval EvaluationLoaderFunc,
	loadBaseline BaselineLoaderFunc,
	compare BaselineCompareFunc,
) (*BaselineComparer, error) {
	switch {
	case loadEval == nil:
		return nil, errors.New("gate.NewBaselineComparer: loadEvaluation is nil")
	case loadBaseline == nil:
		return nil, errors.New("gate.NewBaselineComparer: loadBaseline is nil")
	case compare == nil:
		return nil, errors.New("gate.NewBaselineComparer: compare is nil")
	}
	return &BaselineComparer{
		sanitizer:      san,
		loadEvaluation: loadEval,
		loadBaseline:   loadBaseline,
		compare:        compare,
	}, nil
}

// CompareAgainstBaseline loads evaluation and baseline and compares their
// single-control and compound findings. An evaluation that hides
// single-control findings (compound-only output) cannot be compared: it
// returns an invalid-input error rather than a pass that saw only part.
func (b *BaselineComparer) CompareAgainstBaseline(ctx context.Context, evalPath, baselinePath string) (BaselineCounts, error) {
	eval, err := b.loadEvaluation(ctx, evalPath)
	if err != nil {
		return BaselineCounts{}, fmt.Errorf("loading evaluation: %w", err)
	}
	if eval.HidesAtomicFindings() {
		return BaselineCounts{}, fmt.Errorf("%s: %w: %w", evalPath, report.ErrAtomicFindingsHidden, appcontracts.ErrInvalidInput)
	}
	base, err := b.loadBaseline(ctx, baselinePath, kernel.KindBaseline)
	if err != nil {
		return BaselineCounts{}, fmt.Errorf("loading baseline: %w", err)
	}
	bc := b.compare(b.sanitizer, base.Findings, eval.BaselineEntries())
	newCompound := 0
	for _, e := range bc.Comparison.New {
		if e.IsCompound() {
			newCompound++
		}
	}
	records := base.RecordsCompoundFindings || slices.ContainsFunc(base.Findings, evaluation.BaselineEntry.IsCompound)
	return BaselineCounts{
		Current: len(bc.Current),
		New:     len(bc.Comparison.New),
		Note:    evaluation.OldBaselineNote(records, newCompound),
	}, nil
}

// OverdueCounter counts overdue upcoming risk items.
type OverdueCounter struct {
	loadAssets      AssetLoaderFunc
	newCELEvaluator CELEvaluatorFactory
}

// NewOverdueCounter constructs an OverdueCounter; both dependencies
// are required.
func NewOverdueCounter(
	loadAssets AssetLoaderFunc,
	newCEL CELEvaluatorFactory,
) (*OverdueCounter, error) {
	switch {
	case loadAssets == nil:
		return nil, errors.New("gate.NewOverdueCounter: loadAssets is nil")
	case newCEL == nil:
		return nil, errors.New("gate.NewOverdueCounter: newCELEvaluator is nil")
	}
	return &OverdueCounter{loadAssets: loadAssets, newCELEvaluator: newCEL}, nil
}

// CountOverdue loads observations + controls + CEL, then delegates
// the overdue-counting business rule to internal/app/gate.
// The adapter owns I/O wiring only.
func (o *OverdueCounter) CountOverdue(ctx context.Context, controlsDir, observationsDir string, maxUnsafe time.Duration, now time.Time) (int, error) {
	loaded, err := o.loadAssets(ctx, observationsDir, controlsDir)
	if err != nil {
		return 0, err
	}
	celEval, err := o.newCELEvaluator()
	if err != nil {
		return 0, err
	}
	return CountOverdue(OverdueRequest{
		Controls:                loaded.Controls,
		Snapshots:               loaded.Snapshots,
		GlobalMaxUnsafeDuration: maxUnsafe,
		EvalTime:                now,
		PredicateEval:           celEval,
	}), nil
}
