package gate

import (
	"context"
	"errors"
	"fmt"
	"slices"

	appcontracts "github.com/sufield/stave/internal/core/contracts"
	"github.com/sufield/stave/internal/core/evaluation"
	"github.com/sufield/stave/internal/core/kernel"
	"github.com/sufield/stave/internal/core/report"
	"github.com/sufield/stave/internal/core/reporting"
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

// load loads an evaluation and refuses one that a filter flag left results out
// of: its verdict could be wrong.
func (f *FindingsCounter) load(ctx context.Context, path string) (*report.Assessment, error) {
	eval, err := f.loadEvaluation(ctx, path)
	if err != nil {
		return nil, err
	}
	if err := eval.RequireUnfiltered(); err != nil {
		return nil, fmt.Errorf("%s: %w: %w", path, err, appcontracts.ErrInvalidInput)
	}
	return eval, nil
}

// CountViolations loads an evaluation and returns its violation count, with
// the findings that the file leaves out, and its compound-finding count.
func (f *FindingsCounter) CountViolations(ctx context.Context, path string) (ViolationCounts, error) {
	eval, err := f.load(ctx, path)
	if err != nil {
		return ViolationCounts{}, err
	}
	return ViolationCounts{
		Violations:  eval.ViolationCount(),
		Omitted:     eval.ViolationsOmitted,
		Compound:    len(eval.ChainFindings),
		Unevaluated: len(eval.UnevaluatedAssets),
		NotChecked:  eval.NotChecked(),
	}, nil
}

// CountIndeterminate loads an evaluation and returns how many results are
// indeterminate (data missing).
func (f *FindingsCounter) CountIndeterminate(ctx context.Context, path string) (int, error) {
	eval, err := f.load(ctx, path)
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
// single-control and compound findings. An evaluation that leaves results out
// cannot be compared: it returns an invalid-input error rather than a pass
// that saw only part.
func (b *BaselineComparer) CompareAgainstBaseline(ctx context.Context, evalPath, baselinePath string) (BaselineCounts, error) {
	eval, err := b.loadEvaluation(ctx, evalPath)
	if err != nil {
		return BaselineCounts{}, err
	}
	if err = eval.RequireAllResults(); err != nil {
		return BaselineCounts{}, fmt.Errorf("%s: %w: %w", evalPath, err, appcontracts.ErrInvalidInput)
	}
	base, err := b.loadBaseline(ctx, baselinePath, kernel.KindBaseline)
	if err != nil {
		return BaselineCounts{}, err
	}
	renamed := eval.RenamedChains()
	for i := range base.Findings {
		f := &base.Findings[i]
		if c := renamed[report.ChainOnAsset{Chain: f.ChainID, Asset: f.AssetID}]; c != nil {
			f.ChainID, f.FindingID = c.ChainID, c.FindingID
		}
	}
	bc := b.compare(b.sanitizer, base.Findings, eval.BaselineEntries())
	newCompound := 0
	for i := range bc.Comparison.New {
		if bc.Comparison.New[i].IsCompound() {
			newCompound++
		}
	}
	notSeen, undecidedChains := reporting.Unproven(eval, base)
	records := base.RecordsCompoundFindings || slices.ContainsFunc(base.Findings, evaluation.BaselineEntry.IsCompound)
	return BaselineCounts{
		Current:         len(bc.Current),
		New:             len(bc.Comparison.New),
		NotSeen:         notSeen,
		UndecidedChains: undecidedChains,
		Unevaluated:     len(eval.UnevaluatedAssets),
		Note:            evaluation.OldBaselineNote(records, newCompound),
		NotChecked:      eval.NotChecked(),
	}, nil
}
