package controldef

import (
	"cmp"
	"fmt"
	"reflect"
	"slices"

	"github.com/sufield/stave/internal/core/predicate"
)

// PredicateRule represents a single logical gate in a security policy.
// It can be a simple field comparison or a nested "any/all" block.
type PredicateRule struct {
	// Simple field comparison
	Field          predicate.FieldPath
	Op             predicate.Operator
	Value          Operand
	ValueFromParam predicate.ParamRef

	// Nested logic blocks
	Any []PredicateRule
	All []PredicateRule
}

// IsEmpty reports whether the rule is an unconfigured leaf rule with no
// nested logic blocks, no field path, and no operator.
func (r PredicateRule) IsEmpty() bool {
	return len(r.Any) == 0 && len(r.All) == 0 && r.Field.IsZero() && r.Op == ""
}

// ExtractMisconfigurations traverses the predicate tree to pull the actual observed
// values for every field mentioned in the unsafe predicate.
// Returns a sorted, deduplicated slice of misconfigurations.
func ExtractMisconfigurations(p *UnsafePredicate, ctx *EvalContext) []Misconfiguration {
	if p == nil {
		return nil
	}
	// PredicateRule.collect dereferences ctx (ctx.PropertyMap()) so a
	// nil ctx panics inside the recursion. Reject here rather than
	// hoping every caller threads a non-nil context — the function
	// already returns nil for nil predicates, returning nil for nil
	// context is the natural sibling.
	if ctx == nil {
		return nil
	}

	var disjunctionSeq int
	var misconfigurations []Misconfiguration
	if len(p.Any) > 0 {
		disjunctionSeq++
		topID := disjunctionSeq
		for i := range p.Any {
			misconfigurations = p.Any[i].collect(ctx, misconfigurations, &disjunctionSeq, topID, branchBit(i))
		}
	}
	for i := range p.All {
		misconfigurations = p.All[i].collect(ctx, misconfigurations, &disjunctionSeq, 0, 0)
	}

	if len(misconfigurations) == 0 {
		return nil
	}

	// Sort by Property, Operator, then UnsafeValue for fully deterministic output.
	slices.SortFunc(misconfigurations, func(a, b Misconfiguration) int {
		if n := cmp.Compare(a.Property.String(), b.Property.String()); n != 0 {
			return n
		}
		if n := cmp.Compare(string(a.Operator), string(b.Operator)); n != 0 {
			return n
		}
		return cmp.Compare(fmt.Sprint(a.UnsafeValue), fmt.Sprint(b.UnsafeValue))
	})

	// Remove adjacent duplicates (same property checked multiple times in a logic tree).
	// Uses fmt.Sprint for UnsafeValue since it is type any and may not be comparable with ==.
	// A duplicate from another branch of the same any block keeps its
	// branch: the shared kind leaf belongs to every branch it appears in.
	out := misconfigurations[:1]
	for _, m := range misconfigurations[1:] {
		last := &out[len(out)-1]
		if last.Property.String() == m.Property.String() &&
			last.Operator == m.Operator &&
			fmt.Sprint(last.UnsafeValue) == fmt.Sprint(m.UnsafeValue) {
			if last.DisjunctionID == m.DisjunctionID {
				last.Branches |= m.Branches
			}
			continue
		}
		out = append(out, m)
	}
	return out
}

// branchBit identifies branch i of an any block.
// shortcut: blocks with more than 64 branches share bits, which makes those
// branches harder to confirm (more inconclusive, never a false violation);
// widen the mask if a control ever needs that many.
func branchBit(i int) uint64 { return 1 << (uint(i) % 64) }

// collect appends discovered misconfigurations and returns the updated slice.
// disjunctionSeq is a monotonic counter; parentDisjunction is the ID of the
// enclosing `any` block (0 = no enclosing disjunction).
// parentBranches is the branch of that block the rule sits in.
func (r *PredicateRule) collect(ctx *EvalContext, misconfigurations []Misconfiguration, disjunctionSeq *int, parentDisjunction int, parentBranches uint64) []Misconfiguration {
	if len(r.Any) > 0 {
		*disjunctionSeq++
		id := *disjunctionSeq
		for i := range r.Any {
			misconfigurations = r.Any[i].collect(ctx, misconfigurations, disjunctionSeq, id, branchBit(i))
		}
	}
	for i := range r.All {
		misconfigurations = r.All[i].collect(ctx, misconfigurations, disjunctionSeq, parentDisjunction, parentBranches)
	}

	if r.Field.IsZero() {
		return misconfigurations
	}

	val, found := resolvePropertyValue(ctx.PropertyMap(), r.Field.Parts())
	if r.Field.String() == IdentitiesField {
		found = len(ctx.Identities) > 0
	}

	unsafeVal := r.Value.Raw()
	if r.ValueFromParam != "" {
		if pVal, ok := ctx.Params.Get(string(r.ValueFromParam)); ok {
			unsafeVal = pVal
		}
	}

	// An asset's own id, type and vendor are named string types. Report a plain
	// string, as for any other field.
	if rv := reflect.ValueOf(val); rv.Kind() == reflect.String {
		val = rv.String()
	}

	// An object compared with "" only asks whether it was collected.
	if _, isObject := val.(map[string]any); isObject && unsafeVal == "" {
		return misconfigurations
	}

	return append(misconfigurations, Misconfiguration{
		Property: predicate.NewFieldPath(r.Field.TrimPrefix(propertiesPathPrefix)),
		// Only record val when the field was actually present. The
		// previous (val, _) shape collapsed "field absent" and "field
		// has nil value" into the same evidence row — operators
		// triaging a finding could not tell which condition fired.
		ActualValue:   val,
		FieldAbsent:   !found,
		Operator:      r.Op,
		UnsafeValue:   unsafeVal,
		Category:      classifyProperty(r.Field.String()),
		DisjunctionID: parentDisjunction,
		Branches:      parentBranches,
	})
}
