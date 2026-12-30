package controlcheck

import (
	"slices"
	"testing"

	policy "github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/internal/core/diag"
	"github.com/sufield/stave/internal/core/kernel"
	"github.com/sufield/stave/internal/core/predicate"
)

func rule(field string, op predicate.Operator, v policy.Operand) policy.PredicateRule {
	return policy.PredicateRule{Field: predicate.NewFieldPath(field), Op: op, Value: v}
}

// A contract type that contradicts a built-in control's literal is reported
// once per field, naming both sides; a "true" string for a boolean field
// and an agreeing literal are not conflicts.
func TestContractConflicts(t *testing.T) {
	contract := map[string]string{"secret.sensitivity": "boolean", "storage.public": "boolean", "storage.name": "string"}
	ctls := []policy.ControlDefinition{
		{ID: "CTL.SECRET.BLAST.001", UnsafePredicate: policy.UnsafePredicate{All: []policy.PredicateRule{
			rule("properties.secret.sensitivity", predicate.OpEq, policy.Str("phi")),
			rule("properties.storage.public", predicate.OpEq, policy.Str("true")),
			rule("properties.storage.name", predicate.OpEq, policy.Str("logs")),
		}}},
		{ID: "CTL.SECRET.BLAST.002", UnsafePredicate: policy.UnsafePredicate{Any: []policy.PredicateRule{
			rule("properties.secret.sensitivity", predicate.OpEq, policy.Str("pii")),
		}}},
	}
	got := ContractConflicts(ctls, func(f string) string { return contract[f] })
	if len(got) != 1 {
		t.Fatalf("got %d findings, want 1: %v", len(got), got)
	}
	f := got[0]
	want := `contract declares boolean for secret.sensitivity; CTL.SECRET.BLAST.001 compares with string "phi"; decide the type from the source API`
	if f.RuleID != diag.RuleContractTypeConflict || f.Message != want {
		t.Errorf("got %s %q, want %q", f.RuleID, f.Message, want)
	}
	if row := Row(f); row != "CONTRACT_TYPE_CONFLICT\tsecret.sensitivity\tcontract boolean; literal string" {
		t.Errorf("row = %q", row)
	}
}

// A control may only ask for the kinds that the list of types allows. A field
// that the list doesn't have is reported in the catalog, not in lint.
func TestKindNotListed(t *testing.T) {
	kinds := map[string]map[string][]string{
		"role": {"identity.kind": {"role"}},
		"zone": {"network.kind": {"record", "zone"}},
		"key":  {},
	}
	lk := Lookups{AssetKinds: func(t string) map[string][]string { return kinds[t] }}
	eq := func(field, kind string) policy.PredicateRule {
		return rule("properties."+field, predicate.OpEq, policy.Str(kind))
	}
	for name, tc := range map[string]struct {
		types      []kernel.AssetType
		any        bool
		rules      []policy.PredicateRule
		gate, lint []string
	}{
		"allowed":                  {types: []kernel.AssetType{"role"}, rules: []policy.PredicateRule{eq("identity.kind", "role")}},
		"wrong value":              {types: []kernel.AssetType{"role"}, rules: []policy.PredicateRule{eq("identity.kind", "iam_role")}, gate: []string{"identity.kind iam_role"}, lint: []string{"identity.kind iam_role"}},
		"one of two values":        {types: []kernel.AssetType{"zone"}, rules: []policy.PredicateRule{eq("network.kind", "zone")}},
		"another type's":           {types: []kernel.AssetType{"role", "zone"}, rules: []policy.PredicateRule{eq("identity.kind", "role"), eq("network.kind", "nothing")}, gate: []string{"network.kind nothing", "zone"}, lint: []string{"network.kind nothing", "zone"}},
		"a branch per type":        {types: []kernel.AssetType{"role", "zone"}, any: true, rules: []policy.PredicateRule{eq("identity.kind", "role"), eq("network.kind", "zone")}},
		"type left out":            {types: []kernel.AssetType{"role", "zone"}, rules: []policy.PredicateRule{eq("identity.kind", "role")}, gate: []string{"zone"}},
		"field not listed":         {types: []kernel.AssetType{"key"}, rules: []policy.PredicateRule{eq("security.kind", "key")}, gate: []string{"security.kind key"}},
		"a type of the user's own": {types: []kernel.AssetType{"mine"}, rules: []policy.PredicateRule{eq("identity.kind", "x")}},
		"every type":               {rules: []policy.PredicateRule{eq("identity.kind", "x")}},
	} {
		ctl := policy.ControlDefinition{ID: "CTL.A.001", ApplicableAssetTypes: tc.types, UnsafePredicate: policy.UnsafePredicate{All: tc.rules}}
		if tc.any {
			ctl.UnsafePredicate = policy.UnsafePredicate{Any: tc.rules}
		}
		for mode, want := range map[Mode][]string{Gate: tc.gate, Lint: tc.lint} {
			var got []string
			for _, f := range Check(&ctl, mode, lk) {
				if f.RuleID != diag.RuleControlKindTypeMismatch || !f.IsError() {
					t.Errorf("%s: %s %s", name, f.RuleID, f.Message)
				}
				d, _ := f.Resource.Get(AttrDetail)
				got = append(got, d)
			}
			slices.Sort(got)
			if !slices.Equal(got, want) {
				t.Errorf("%s, mode %d: %q, want %q", name, mode, got, want)
			}
		}
	}
}
