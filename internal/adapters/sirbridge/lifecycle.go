package sirbridge

import (
	"context"
	"fmt"

	"github.com/sufield/stave/internal/core/asset"
	"github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/internal/core/evaluation"
	"github.com/sufield/stave/internal/core/evaluation/engine"
	"github.com/sufield/stave/internal/core/kernel"
)

// EngineLifecycleSource implements sir.LifecycleSource by
// delegating to the engine's canonical
// BuildLifecyclesPerControl. The CEL evaluator is injected at
// construction time — the SIR core forbids importing celeval
// directly, so the caller (the export sir CLI, future
// integration tests) constructs the evaluator and hands it in.
//
// Returning the engine's map directly preserves the lifecycle
// invariants (sorted history, sticky clamped flag, active-window
// state) the SIR builder reads in exposureWindowsFromLifecycles.
// No translation happens here.
type EngineLifecycleSource struct {
	predicateEval   controldef.PredicateEval
	predicateParser controldef.PredicateParser
}

// NewEngineLifecycleSource returns a lifecycle source that
// delegates to engine.BuildLifecyclesPerControl using the
// supplied predicate evaluator. The evaluator must be the same
// one the assessor would use; mismatched evaluators would make
// the SIR's Temporal.Windows disagree with the assessor's
// findings, breaking differential-test parity in Iter 4. The parser
// must be the assessor's too: dropIndeterminate uses it to expand
// predicates when classifying a lifecycle as indeterminate.
func NewEngineLifecycleSource(eval controldef.PredicateEval, parser controldef.PredicateParser) *EngineLifecycleSource {
	return &EngineLifecycleSource{predicateEval: eval, predicateParser: parser}
}

// Lifecycles satisfies sir.LifecycleSource.
func (s *EngineLifecycleSource) Lifecycles(controls []controldef.ControlDefinition, snapshots []asset.Snapshot) (map[kernel.ControlID]map[asset.ID]*asset.ExposureLifecycle, error) {
	// context.Background(): the sir.LifecycleSource interface (and
	// sir.Builder.Build above it) does not yet carry a ctx, so caller
	// cancellation cannot reach this SIR path. Wiring ctx through the SIR
	// builder chain is a separate change; the interruptibility bug this
	// fixes is on the assessor's Assess path, which passes its real ctx.
	lc, err := engine.BuildLifecyclesPerControl(context.Background(), controls, snapshots, s.predicateEval)
	if err != nil {
		return nil, fmt.Errorf("build lifecycles: %w", err)
	}
	s.dropIndeterminate(lc, controls, snapshots)
	return lc, nil
}

// dropIndeterminate removes (control, asset) lifecycles whose predicate
// matched only because a field it reads is absent. The CEL compiler
// treats a comparison on an absent field as "unknown → fire" so the
// assessor can report the control INDETERMINATE; the assessor then
// classifies those findings with Finding.IsIndeterminate. The SIR has
// no such classification, so without this filter an unevaluable
// control would be exported as an exposure window and contributed_by
// fact, and every downstream engine would read "could not check" as
// "exposed".
func (s *EngineLifecycleSource) dropIndeterminate(lc map[kernel.ControlID]map[asset.ID]*asset.ExposureLifecycle, controls []controldef.ControlDefinition, snapshots []asset.Snapshot) {
	byID := make(map[kernel.ControlID]*controldef.ControlDefinition, len(controls))
	for i := range controls {
		byID[controls[i].ID] = &controls[i]
	}
	ids := engine.BuildIdentityIndex(snapshots)
	for ctlID, perAsset := range lc {
		ctl, ok := byID[ctlID]
		if !ok {
			continue
		}
		for assetID, l := range perAsset {
			if l == nil {
				continue
			}
			ctx := controldef.NewAssetEvalContext(l.Asset(), ctl.Params, s.predicateParser, ids.At(l.LastObservedAt())...)
			f := evaluation.Finding{Evidence: evaluation.Evidence{
				Misconfigurations: controldef.ExtractMisconfigurations(&ctl.UnsafePredicate, ctx),
			}}
			if f.IsIndeterminate() {
				delete(perAsset, assetID)
			}
		}
	}
}
