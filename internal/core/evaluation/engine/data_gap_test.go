package engine

import (
	"slices"
	"testing"

	stavecel "github.com/sufield/stave/internal/adapters/cel"
	"github.com/sufield/stave/internal/core/asset"
	policy "github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/internal/core/kernel"
	"github.com/sufield/stave/internal/core/predicate"
)

func leaf(field string, op predicate.Operator, v any) policy.PredicateRule {
	r := policy.PredicateRule{Field: predicate.NewFieldPath(field), Op: op}
	if v != nil {
		r.Value = policy.NewOperand(v)
	}
	return r
}

func anyOpen(field string) policy.PredicateRule {
	return leaf(field, predicate.OpAnyMatch, map[string]any{"any": []any{map[string]any{"field": "cidr", "op": "eq", "value": "0.0.0.0/0"}}})
}

// A check that passed is reported as a data gap only when absent or null
// fields leave the predicate's result unknown.
func TestDataGapFinding(t *testing.T) {
	eval := stavecel.MustPredicateEval()
	publicTrue := leaf("properties.public", predicate.OpEq, true)
	unencrypted := leaf("properties.encrypted", predicate.OpEq, false)
	guard := leaf("properties.public", predicate.OpPresent, nil)

	cases := []struct {
		name  string
		pred  policy.UnsafePredicate
		props map[string]any
		want  []string // missing fields; nil means no gap
	}{
		{"all fields present", policy.UnsafePredicate{All: []policy.PredicateRule{publicTrue, unencrypted}},
			map[string]any{"public": true, "encrypted": true}, nil},
		{"another all condition is false", policy.UnsafePredicate{All: []policy.PredicateRule{publicTrue, unencrypted}},
			map[string]any{"public": false}, nil},
		{"missing field", policy.UnsafePredicate{All: []policy.PredicateRule{publicTrue, unencrypted}},
			map[string]any{"public": true}, []string{"encrypted"}},
		{"null field", policy.UnsafePredicate{All: []policy.PredicateRule{publicTrue, unencrypted}},
			map[string]any{"public": true, "encrypted": nil}, []string{"encrypted"}},
		{"present guarding a comparison", policy.UnsafePredicate{All: []policy.PredicateRule{guard, publicTrue}},
			map[string]any{"other": 1}, []string{"public"}},
		// any_in_field compares two lists; an absent list is unknown, not "no overlap".
		{"present guarding any_in_field", policy.UnsafePredicate{All: []policy.PredicateRule{
			leaf("properties.granted", predicate.OpPresent, nil),
			leaf("properties.granted", predicate.OpAnyInField, "properties.denied")}},
			map[string]any{"denied": []any{"s3:*"}}, []string{"granted"}},
		{"present alone decides on absence", policy.UnsafePredicate{All: []policy.PredicateRule{guard}},
			map[string]any{"other": 1}, nil},
		{"missing operator decides on absence", policy.UnsafePredicate{All: []policy.PredicateRule{leaf("properties.public", predicate.OpMissing, nil)}},
			map[string]any{"public": true}, nil},
		{"any_match on a missing list", policy.UnsafePredicate{All: []policy.PredicateRule{anyOpen("properties.net.rules")}},
			map[string]any{"net": map[string]any{"id": "x"}}, []string{"net.rules"}},
		// A derivation says what it couldn't read; its own field would say nothing.
		{"unread data of a derived field", policy.UnsafePredicate{All: []policy.PredicateRule{{Field: predicate.NewFieldPath("properties.net.coverage.full"), Op: predicate.OpEq, Value: policy.Bool(false)}}},
			map[string]any{"net": map[string]any{"coverage": map[string]any{"unread": []any{"net.cidr of b", "net.rules[1]"}}}}, []string{"net.cidr of b", "net.rules[1]"}},
		{"any_match on an empty list", policy.UnsafePredicate{All: []policy.PredicateRule{anyOpen("properties.net.rules")}},
			map[string]any{"net": map[string]any{"rules": []any{}}}, nil},
		// The identities are a list of the snapshot, and this one has none.
		{"any_match on identities", policy.UnsafePredicate{All: []policy.PredicateRule{anyOpen("identities")}},
			map[string]any{"net": map[string]any{}}, []string{"identities"}},
		{"any: a present branch is true", policy.UnsafePredicate{Any: []policy.PredicateRule{publicTrue, unencrypted}},
			map[string]any{"public": true}, nil},
		{"any: present branch false, other unknown", policy.UnsafePredicate{Any: []policy.PredicateRule{publicTrue, unencrypted}},
			map[string]any{"public": false}, []string{"encrypted"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctl := &policy.ControlDefinition{ID: "CTL.TEST.GAP.001", Type: policy.TypeUnsafeState, UnsafePredicate: tc.pred, ApplicableAssetTypes: []kernel.AssetType{"test_resource"}}
			lc, err := asset.NewExposureLifecycle(asset.Asset{ID: "a1", Type: "test_resource", Properties: tc.props})
			if err != nil {
				t.Fatal(err)
			}
			f := dataGapFinding(ctl, lc, eval, nil, nil)
			if tc.want == nil {
				if f != nil {
					t.Fatalf("want no gap, got missing %v", f.MissingFields())
				}
				return
			}
			if f == nil {
				t.Fatalf("want gap on %v, got none", tc.want)
			}
			if got := f.MissingFields(); !slices.Equal(got, tc.want) {
				t.Fatalf("missing fields = %v, want %v", got, tc.want)
			}
			if !f.IsIndeterminate() {
				t.Fatal("gap finding must be indeterminate")
			}
		})
	}

	lc, _ := asset.NewExposureLifecycle(asset.Asset{ID: "a1", Type: "test_resource", Properties: map[string]any{}})
	marker := &policy.ControlDefinition{ID: "CTL.TEST.MARK.001", Type: policy.TypeMarker,
		ApplicableAssetTypes: []kernel.AssetType{"test_resource"},
		UnsafePredicate:      policy.UnsafePredicate{All: []policy.PredicateRule{unencrypted}}}
	if dataGapFinding(marker, lc, eval, nil, nil) == nil {
		t.Error("a marker's gap must reach the chains (reports leave it out, see UndecidedMarkers)")
	}
	untyped := &policy.ControlDefinition{ID: "CTL.TEST.ANY.001", Type: policy.TypeUnsafeState,
		UnsafePredicate: policy.UnsafePredicate{All: []policy.PredicateRule{unencrypted}}}
	if dataGapFinding(untyped, lc, eval, nil, nil) != nil {
		t.Error("a control that names no asset type makes no claim about the asset's fields")
	}
}
