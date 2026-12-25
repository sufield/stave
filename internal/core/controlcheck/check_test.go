package controlcheck

import (
	"testing"

	policy "github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/internal/core/diag"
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
