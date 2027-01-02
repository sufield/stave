package engine

import (
	"errors"
	"fmt"
	"slices"
	"strings"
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
	misconfigs := nameUnread(policy.ExtractMisconfigurations(&in.Control.UnsafePredicate, ctx), a.Map())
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
// that only guards a comparison of the same field does not. An untyped
// control makes no claim that every asset carries its fields, so it reports
// gaps only for any_match and the *_field operators, and only when the asset
// has the object that the field belongs to, or the field is identities. The
// compiled predicate does the same for the other comparisons. Returns nil when the pass is certain.
func dataGapFinding(ctl *policy.ControlDefinition, t *asset.ExposureLifecycle, eval policy.PredicateEval, parse policy.PredicateParser, ids []asset.CloudIdentity) *evaluation.Finding {
	if ctl == nil || t == nil || eval == nil {
		return nil
	}
	untyped := !ctl.HasApplicableAssetTypes()
	if untyped && !usesOperator(ctl, func(r policy.PredicateRule) bool { return matchesItems(r) || comparesFields(r.Op) }) {
		return nil
	}
	gap := dataGap(ctl, t.Asset(), eval, parse, ids, untyped)
	if len(gap) == 0 {
		return nil
	}
	f := newBaseFinding(ctl, t)
	if f == nil {
		return nil
	}
	f.Evidence = evaluation.Evidence{Misconfigurations: gap}
	return f
}

// DataGap returns the missing fields that leave the predicate's result
// unknown, for a control of any kind; nil when the result is certain.
func DataGap(ctl *policy.ControlDefinition, a asset.Asset, eval policy.PredicateEval, parse policy.PredicateParser, ids []asset.CloudIdentity) []policy.Misconfiguration {
	return dataGap(ctl, a, eval, parse, ids, false)
}

func dataGap(ctl *policy.ControlDefinition, a asset.Asset, eval policy.PredicateEval, parse policy.PredicateParser, ids []asset.CloudIdentity, needsParent bool) []policy.Misconfiguration {
	g := gapEval{ctl: ctl, a: a, props: a.Map(), eval: eval, parse: parse, ids: ids, compared: comparedFields(ctl.UnsafePredicate), needsParent: needsParent}
	if g.predicate(ctl.UnsafePredicate) != triUnknown {
		return nil
	}
	return nameUnread(g.unknown, g.props)
}

// undecideItems makes the finding undecided when its any_match rule holds only
// because an item lacks a field: the evidence of the finding names the list,
// not the fields of its items.
func undecideItems(f *evaluation.Finding, ctl *policy.ControlDefinition, a asset.Asset, eval policy.PredicateEval, parse policy.PredicateParser, ids []asset.CloudIdentity) {
	if f == nil || eval == nil || !usesOperator(ctl, matchesItems) {
		return
	}
	if gap := DataGap(ctl, a, eval, parse, ids); len(gap) > 0 {
		f.Evidence.Misconfigurations = gap
		f.ReasoningTrace = evaluation.ReasoningTraceFromMisconfigurations(gap)
		f.Delta = nil
	}
}

func usesOperator(ctl *policy.ControlDefinition, is func(policy.PredicateRule) bool) bool {
	found := false
	ctl.UnsafePredicate.Walk(func(r policy.PredicateRule) { found = found || is(r) })
	return found
}

// matchesItems reports whether the rule looks at the items of a list of the
// asset, or at the identities of the snapshot.
func matchesItems(r policy.PredicateRule) bool {
	return r.Op == predicate.OpAnyMatch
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
	parse   policy.PredicateParser
	ids     []asset.CloudIdentity
	unknown []policy.Misconfiguration
	// compared holds fields some leaf reads with a non-absence operator.
	// A present check on such a field only guards the comparison, so an
	// absent field leaves the result unknown rather than false.
	compared map[string]bool
	// needsParent leaves out the fields of an object that the asset doesn't
	// have at all (storage in properties.storage.x).
	needsParent bool
}

func comparedFields(p policy.UnsafePredicate) map[string]bool {
	out := map[string]bool{}
	p.Walk(func(r policy.PredicateRule) {
		if !r.Field.IsZero() && !predicate.DecidesOnAbsence(r.Op) {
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
	value, ok, isConfig := r.FieldValue(g.props)
	if r.Field.String() == policy.IdentitiesField {
		value, ok = identityItems(g.ids), g.ids != nil
	}
	if isConfig && (guard || !predicate.DecidesOnAbsence(r.Op)) && (!ok || value == nil) {
		return g.missing(r, r.Field.String())
	}
	if other, isPath := r.Value.Raw().(string); isPath && comparesFields(r.Op) && r.ValueFromParam == "" {
		list, isList := value.([]any)
		_, ok, _ := policy.PredicateRule{Field: predicate.NewFieldPath(other)}.FieldValue(g.props)
		// An empty list has nothing to compare, whatever the other field holds.
		if !ok && (!isList || len(list) > 0) {
			return g.missing(r, other)
		}
	}
	if list, isList := value.([]any); isList && matchesItems(r) {
		return g.items(r, list)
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

// identityItems returns the identities as the items of an any_match rule.
func identityItems(ids []asset.CloudIdentity) []any {
	out := make([]any, len(ids))
	for i := range ids {
		m := ids[i].Map()
		m["id"], m["type"], m["vendor"] = string(ids[i].ID), string(ids[i].Type), string(ids[i].Vendor)
		out[i] = m
	}
	return out
}

// missing notes that the rule can't be decided without the field.
func (g *gapEval) missing(r policy.PredicateRule, field string) tri {
	if g.needsParent && field != policy.IdentitiesField {
		parts := strings.Split(field, ".")
		if len(parts) < 3 {
			return triFalse
		}
		if _, ok := g.props[parts[1]]; !ok {
			return triFalse
		}
	}
	g.unknown = append(g.unknown, policy.Misconfiguration{
		Property:    predicate.NewFieldPath(strings.TrimPrefix(field, "properties.")),
		FieldAbsent: true,
		Operator:    r.Op,
		UnsafeValue: r.Value.Raw(),
	})
	return triUnknown
}

// nameUnread replaces an absent derived field by what its derivation couldn't
// read: the list unread beside the field (see derive.EnrichVPCCIDRCoverage).
func nameUnread(ms []policy.Misconfiguration, props map[string]any) []policy.Misconfiguration {
	var out []policy.Misconfiguration
	for _, m := range ms {
		field := m.Property.String()
		var unread []any
		if dot := strings.LastIndex(field, "."); m.FieldAbsent && dot > 0 {
			list, _, _ := policy.PredicateRule{Field: predicate.NewFieldPath("properties." + strings.TrimPrefix(field[:dot], "properties.") + ".unread")}.FieldValue(props)
			unread, _ = list.([]any)
		}
		if len(unread) == 0 {
			out = append(out, m)
		}
		for _, item := range unread {
			name, _ := item.(string)
			m.Property = predicate.NewFieldPath(name)
			if !slices.ContainsFunc(out, func(o policy.Misconfiguration) bool { return o.Property.String() == m.Property.String() }) {
				out = append(out, m)
			}
		}
	}
	return out
}

// items answers an any_match rule: each item is checked like an asset whose
// properties are the item.
func (g *gapEval) items(r policy.PredicateRule, list []any) tri {
	nested, err := g.nested(r.Value.Raw())
	if err != nil || nested == nil {
		return triFalse // reported by the main pass
	}
	p := policy.UnsafePredicate{Any: itemRules(nested.Any), All: itemRules(nested.All)}
	res := triFalse
	named := map[string]bool{}
	for _, item := range list {
		props, ok := item.(map[string]any)
		if !ok {
			continue
		}
		one := gapEval{ctl: g.ctl, a: g.a, props: props, eval: g.eval, parse: g.parse, ids: g.ids, compared: comparedFields(p)}
		one.a.Properties = props
		itemRes := one.predicate(p)
		res = or3(res, itemRes)
		if itemRes != triUnknown {
			continue
		}
		for _, m := range one.unknown {
			name := r.Field.TrimPrefix("properties.") + "[]." + m.Property.String()
			if !named[name] {
				named[name] = true
				m.Property = predicate.NewFieldPath(name)
				g.unknown = append(g.unknown, m)
			}
		}
	}
	return res
}

func (g *gapEval) nested(v any) (*policy.UnsafePredicate, error) {
	switch p := v.(type) {
	case *policy.UnsafePredicate:
		return p, nil
	case policy.UnsafePredicate:
		return &p, nil
	}
	if g.parse == nil {
		return nil, nil
	}
	return g.parse(v)
}

// itemRules makes the rules about an item read the properties of an asset.
func itemRules(rules []policy.PredicateRule) []policy.PredicateRule {
	out := slices.Clone(rules)
	for i := range out {
		r := &out[i]
		if !r.Field.IsZero() {
			r.Field = predicate.NewFieldPath("properties." + r.Field.String())
		}
		if other, ok := r.Value.Raw().(string); ok && comparesFields(r.Op) && r.ValueFromParam == "" {
			r.Value = policy.NewOperand("properties." + other)
		}
		r.Any, r.All = itemRules(r.Any), itemRules(r.All)
	}
	return out
}
