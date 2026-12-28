package eval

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
	"github.com/sufield/stave/internal/core/ports"
)

// DirectoryEvaluationRequest describes a loaded-on-demand evaluation over an
// observations directory.
type DirectoryEvaluationRequest struct {
	ObservationsDir string
	// Earlier is older history that the directory may lack, such as the state
	// before a fix. Snapshots as new as the directory's newest are ignored, and
	// so are those that a collector took at the same time as one in it.
	Earlier           []asset.Snapshot
	Controls          []policy.ControlDefinition
	MaxUnsafeDuration time.Duration
	Clock             ports.Clock
	StaveVersion      string
	ObservationLoader appcontracts.ObservationRepository
	CELEvaluator      policy.PredicateEval
	// ChainDefs, when set, are detected on the result as stave apply does.
	ChainDefs []policy.ChainDefinition
	// KnownControlIDs: see AssessmentConfig.KnownControlIDs.
	KnownControlIDs []kernel.ControlID
}

// RunDirectoryEvaluation loads snapshots and evaluates them against controls.
// It also returns the directory's own snapshots.
func RunDirectoryEvaluation(ctx context.Context, req DirectoryEvaluationRequest) (*evaluation.ComplianceReport, []asset.Snapshot, error) {
	if req.ObservationLoader == nil {
		return nil, nil, errors.New("observation loader is required")
	}

	loadResult, err := req.ObservationLoader.LoadSnapshots(ctx, req.ObservationsDir)
	if err != nil {
		return nil, nil, fmt.Errorf("load observations from %s: %w", req.ObservationsDir, err)
	}
	snapshots := loadResult.Snapshots
	if len(snapshots) == 0 {
		return nil, nil, fmt.Errorf("%w: no snapshots in %s", ErrNoSnapshots, req.ObservationsDir)
	}

	own := snapshots
	snapshots = withEarlier(own, req.Earlier)

	result, err := EvaluateLoaded(ctx, EvaluationRequest{
		Controls:          req.Controls,
		Snapshots:         snapshots,
		MaxUnsafeDuration: req.MaxUnsafeDuration,
		Clock:             req.Clock,
		StaveVersion:      req.StaveVersion,
		CELEvaluator:      req.CELEvaluator,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("evaluation failed: %w", err)
	}
	if len(req.ChainDefs) > 0 {
		warnOrphanedChainRefs(req.ChainDefs, req.Controls, req.KnownControlIDs, nil)
		EnrichReport(&result, req.Controls, req.ChainDefs, snapshots)
	}

	return &result, own, nil
}

// withEarlier returns own preceded by the snapshots of earlier that fill gaps
// in its history.
func withEarlier(own, earlier []asset.Snapshot) []asset.Snapshot {
	_, newest := asset.Snapshots(own).TemporalBounds()
	var all []asset.Snapshot
	for i := range earlier {
		at, by := earlier[i].CapturedAt, earlier[i].Collector()
		if at.Before(newest) && !slices.ContainsFunc(own, func(s asset.Snapshot) bool { return s.CapturedAt.Equal(at) && s.Collector() == by }) {
			all = append(all, earlier[i])
		}
	}
	all = append(all, own...) // last, so that own decides when times are equal
	slices.SortStableFunc(all, func(a, b asset.Snapshot) int { return a.CapturedAt.Compare(b.CapturedAt) })
	return all
}
