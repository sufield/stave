package eval

import (
	"context"
	"errors"
	"fmt"
	"time"

	appcontracts "github.com/sufield/stave/internal/core/contracts"
	policy "github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/internal/core/evaluation"
	"github.com/sufield/stave/internal/core/kernel"
	"github.com/sufield/stave/internal/core/ports"
)

// DirectoryEvaluationRequest describes a loaded-on-demand evaluation over an
// observations directory.
type DirectoryEvaluationRequest struct {
	ObservationsDir   string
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
func RunDirectoryEvaluation(ctx context.Context, req DirectoryEvaluationRequest) (*evaluation.ComplianceReport, int, error) {
	if req.ObservationLoader == nil {
		return nil, 0, errors.New("observation loader is required")
	}

	loadResult, err := req.ObservationLoader.LoadSnapshots(ctx, req.ObservationsDir)
	if err != nil {
		return nil, 0, fmt.Errorf("load observations from %s: %w", req.ObservationsDir, err)
	}
	snapshots := loadResult.Snapshots
	if len(snapshots) == 0 {
		return nil, 0, fmt.Errorf("%w: no snapshots in %s", ErrNoSnapshots, req.ObservationsDir)
	}

	result, err := EvaluateLoaded(ctx, EvaluationRequest{
		Controls:          req.Controls,
		Snapshots:         snapshots,
		MaxUnsafeDuration: req.MaxUnsafeDuration,
		Clock:             req.Clock,
		StaveVersion:      req.StaveVersion,
		CELEvaluator:      req.CELEvaluator,
	})
	if err != nil {
		return nil, 0, fmt.Errorf("evaluation failed: %w", err)
	}
	if len(req.ChainDefs) > 0 {
		warnOrphanedChainRefs(req.ChainDefs, req.Controls, req.KnownControlIDs, nil)
		EnrichReport(&result, req.Controls, req.ChainDefs, snapshots)
	}

	return &result, len(snapshots), nil
}
