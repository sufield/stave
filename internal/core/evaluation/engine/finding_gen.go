package engine

import (
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/sufield/stave/internal/core/asset"
	policy "github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/internal/core/evaluation"
	"github.com/sufield/stave/internal/core/kernel"
	"github.com/sufield/stave/internal/core/predicate"
)

// DurationFindingInput groups the data required to build a duration-based violation finding.
type DurationFindingInput struct {
	ExposureLifecycle *asset.ExposureLifecycle
	Control           *policy.ControlDefinition
	Threshold         time.Duration
	EvalTime          time.Time
	Identities        []asset.CloudIdentity
	PredicateParser   policy.PredicateParser
}

// CreateDurationFinding generates a violation finding specifically for
// duration-based controls.
//
// Return contract — callers must check both values:
//   - (finding, nil): success. Use the finding.
//   - (finding, err): partial success. The finding is still populated
//     (with UnsafeDurationHours set to the -1 sentinel) so the violation
//     is still emitted, and the caller is expected to surface err via
//     its own logger — core/ stays free of side effects.
//   - (nil, err): hard precondition failure. The function rejects
//     malformed input (currently: nil ExposureLifecycle) and returns
//     no finding. Callers that assumed "always non-nil finding" would
//     panic on the next dereference; the strategy.go call site
//     therefore nil-checks the finding before consuming it.
func CreateDurationFinding(in DurationFindingInput) (*evaluation.Finding, error) {
	if in.ExposureLifecycle == nil {
		// Required input. Returning early keeps the engine from
		// dereferencing a nil pointer in the duration / asset path
		// — a malformed call site (test harness, partial result
		// reconstruction) should fail loud rather than panic.
		return nil, errors.New("createDurationFinding: ExposureLifecycle is required")
	}
	if in.Control == nil {
		// Sibling guard: in.Control.Params and in.Control.UnsafePredicate
		// are dereferenced below, and newBaseFinding's ctl.Metadata()
		// would also fault. Same fail-loud rationale as the
		// ExposureLifecycle branch — a malformed call site is the
		// only way this fires.
		return nil, errors.New("createDurationFinding: Control is required")
	}
	a := in.ExposureLifecycle.Asset()
	duration, durationErr := in.ExposureLifecycle.ExposureDuration(in.EvalTime)
	if durationErr != nil {
		// Sentinel: -1 hour. Plain `-1` is a Duration of -1 nanosecond,
		// and -1ns.Hours() ≈ -2.78e-13, which downstream renderers
		// would print as "0.00 hours" — visually indistinguishable
		// from a real "no exposure observed" result. Using -1 hour
		// makes the sentinel render as "-1.00" so the failed
		// calculation is obvious in evidence output.
		duration = -1 * time.Hour
	}
	ctx := policy.NewAssetEvalContext(a, in.Control.Params, in.PredicateParser, in.Identities...)
	misconfigs := policy.ExtractMisconfigurations(&in.Control.UnsafePredicate, ctx)
	causes := DeriveRootCauses(misconfigs)

	f := newBaseFinding(in.Control, in.ExposureLifecycle)
	if f == nil {
		// The two nil-input guards at the top of CreateDurationFinding
		// already reject the inputs newBaseFinding screens for, but
		// keep this defensive return so a future signature shift
		// (additional nil-tolerant fields, etc.) cannot panic
		// silently on the f.Evidence write below.
		return nil, errors.New("createDurationFinding: newBaseFinding returned nil despite passing input guards")
	}
	f.Evidence = evaluation.Evidence{
		FirstUnsafeAt:       in.ExposureLifecycle.FirstExposedAt(),
		LastSeenUnsafeAt:    in.ExposureLifecycle.LastObservedAt(),
		UnsafeDurationHours: duration.Hours(),
		ThresholdHours:      in.Threshold.Hours(),
		Misconfigurations:   misconfigs,
		RootCauses:          causes,
		SourceEvidence:      ExtractSourceEvidence(a, causes),
		TemporalRisk:        in.ExposureLifecycle.FormatExposureSummary(in.Threshold, in.EvalTime),
	}
	f.ReasoningTrace = evaluation.ReasoningTraceFromMisconfigurations(misconfigs)
	f.Delta = policy.DeriveDeltas(misconfigs)
	if durationErr != nil {
		return f, fmt.Errorf("compute exposure duration for control %s asset %s: %w", in.Control.ID, a.ID, durationErr)
	}
	return f, nil
}

// DeriveRootCauses maps misconfiguration categories to high-level mechanism labels.
// Stable order: identity before resource. Returns [RootCauseGeneral] if
// misconfigurations exist but none are categorized.
func DeriveRootCauses(misconfigs []policy.Misconfiguration) []evaluation.RootCause {
	found := make(map[policy.Category]struct{})
	for _, mc := range misconfigs {
		found[mc.Category] = struct{}{}
	}

	var causes []evaluation.RootCause
	if _, ok := found[policy.CategoryIdentity]; ok {
		causes = append(causes, evaluation.RootCauseIdentity)
	}
	if _, ok := found[policy.CategoryResource]; ok {
		causes = append(causes, evaluation.RootCauseResource)
	}
	if len(causes) == 0 && len(misconfigs) > 0 {
		causes = append(causes, evaluation.RootCauseGeneral)
	}
	return causes
}

// ExtractSourceEvidence retrieves supporting raw data from the asset based on the detected root causes.
func ExtractSourceEvidence(a asset.Asset, causes []evaluation.RootCause) *evaluation.SourceEvidence {
	if len(causes) == 0 {
		return nil
	}

	evidence := &evaluation.SourceEvidence{}

	for _, cause := range causes {
		switch cause {
		case evaluation.RootCauseIdentity:
			evidence.IdentityStatements = toSorted[kernel.StatementID](a.PolicyStatementIDs())
		case evaluation.RootCauseResource:
			evidence.ResourceGrantees = toSorted[kernel.GranteeID](a.ACLGranteeIDs())
		}
	}

	if evidence.IsEmpty() {
		return nil
	}
	return evidence
}

// toSorted clones a string slice, sorts it, and converts to typed IDs.
func toSorted[T ~string](values []string) []T {
	if len(values) == 0 {
		return nil
	}
	sorted := slices.Clone(values)
	slices.Sort(sorted)
	ids := make([]T, len(sorted))
	for i, v := range sorted {
		ids[i] = T(v)
	}
	return ids
}

// dataGapFinding returns an INDETERMINATE finding for a check that passed
// only because data was missing: with every absent or null field read as
// unknown, the predicate's result is unknown rather than false. A pass
// that holds whatever the missing fields contain (another condition of an
// all block is false) is not a gap. Absence operators (missing, present
// alone, identity matches) decide on absence by design; a present check
// that only guards a comparison of the same field does not. Only controls
// that name the asset's type report gaps: an untyped control makes no
// claim that every asset carries its fields. Marker controls only feed
// chains and are skipped. Returns nil when the pass is certain.
func dataGapFinding(ctl *policy.ControlDefinition, t *asset.ExposureLifecycle, eval policy.PredicateEval, ids []asset.CloudIdentity) *evaluation.Finding {
	if ctl == nil || t == nil || eval == nil || ctl.Type == policy.TypeMarker || !ctl.HasApplicableAssetTypes() {
		return nil
	}
	g := gapEval{ctl: ctl, a: t.Asset(), props: t.Asset().Map(), eval: eval, ids: ids, compared: comparedFields(ctl)}
	if g.predicate(ctl.UnsafePredicate) != triUnknown || len(g.unknown) == 0 {
		return nil
	}
	f := newBaseFinding(ctl, t)
	if f == nil {
		return nil
	}
	f.Evidence = evaluation.Evidence{Misconfigurations: g.unknown}
	return f
}

type tri int

const (
	triFalse tri = iota
	triTrue
	triUnknown
)

func and3(a, b tri) tri {
	switch {
	case a == triFalse || b == triFalse:
		return triFalse
	case a == triUnknown || b == triUnknown:
		return triUnknown
	}
	return triTrue
}

func or3(a, b tri) tri {
	switch {
	case a == triTrue || b == triTrue:
		return triTrue
	case a == triUnknown || b == triUnknown:
		return triUnknown
	}
	return triFalse
}

type gapEval struct {
	ctl     *policy.ControlDefinition
	a       asset.Asset
	props   map[string]any
	eval    policy.PredicateEval
	ids     []asset.CloudIdentity
	unknown []policy.Misconfiguration
	// compared holds fields some leaf reads with a non-absence operator.
	// A present check on such a field only guards the comparison, so an
	// absent field leaves the result unknown rather than false.
	compared map[string]bool
}

func comparedFields(ctl *policy.ControlDefinition) map[string]bool {
	out := map[string]bool{}
	ctl.UnsafePredicate.Walk(func(r policy.PredicateRule) {
		if !r.Field.IsZero() && !decidesOnAbsence(r.Op) {
			out[r.Field.String()] = true
		}
	})
	return out
}

// predicate mirrors the compiled semantics: OR over any, AND over all,
// and the two groups joined with AND.
func (g *gapEval) predicate(p policy.UnsafePredicate) tri {
	res := triTrue
	if len(p.Any) > 0 {
		anyRes := triFalse
		for i := range p.Any {
			anyRes = or3(anyRes, g.rule(p.Any[i]))
		}
		res = anyRes
	}
	for i := range p.All {
		res = and3(res, g.rule(p.All[i]))
	}
	return res
}

// rule is the rule's own condition AND its nested any/all groups.
func (g *gapEval) rule(r policy.PredicateRule) tri {
	res := triTrue
	if !r.Field.IsZero() || r.Op != "" {
		res = g.leaf(r)
	}
	if len(r.Any) > 0 || len(r.All) > 0 {
		res = and3(res, g.predicate(policy.UnsafePredicate{Any: r.Any, All: r.All}))
	}
	return res
}

func (g *gapEval) leaf(r policy.PredicateRule) tri {
	guard := r.Op == predicate.OpPresent && g.compared[r.Field.String()]
	if v, ok, isConfig := r.FieldValue(g.props); isConfig && (guard || !decidesOnAbsence(r.Op)) && (!ok || v == nil) {
		g.unknown = append(g.unknown, policy.Misconfiguration{
			Property:    predicate.NewFieldPath(r.Field.TrimPrefix("properties.")),
			FieldAbsent: true,
			Operator:    r.Op,
			UnsafeValue: r.Value.Raw(),
		})
		return triUnknown
	}
	leafOnly := r
	leafOnly.Any, leafOnly.All = nil, nil
	one := *g.ctl
	one.UnsafePredicate = policy.UnsafePredicate{All: []policy.PredicateRule{leafOnly}}
	unsafe, err := g.eval(&one, g.a, g.ids)
	if err != nil || !unsafe {
		return triFalse // evaluation errors are reported by the main pass
	}
	return triTrue
}

// decidesOnAbsence lists the operators whose answer is defined when the
// field is absent (see Finding.IsIndeterminate).
func decidesOnAbsence(op predicate.Operator) bool {
	switch op {
	case predicate.OpMissing, predicate.OpPresent,
		predicate.OpAnyMatch, predicate.OpAnyIdentityMatch, predicate.OpAnyInField:
		return true
	}
	return false
}
