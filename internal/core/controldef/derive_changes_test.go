package controldef

import (
	"testing"

	"github.com/sufield/stave/internal/core/predicate"
)

func TestDeriveChanges_BooleanInversion(t *testing.T) {
	misconfigs := []Misconfiguration{{
		Property:    predicate.NewFieldPath("properties.storage.public_access_block.block_public_acls"),
		ActualValue: false,
		Operator:    predicate.OpEq,
		UnsafeValue: false,
	}}

	changes := DeriveChanges(misconfigs)

	if len(changes) != 1 {
		t.Fatalf("len = %d, want 1", len(changes))
	}
	c := changes[0]
	if c.PropertyPath != "properties.storage.public_access_block.block_public_acls" {
		t.Errorf("PropertyPath = %q", c.PropertyPath)
	}
	if c.CurrentValue != "false" {
		t.Errorf("CurrentValue = %q, want false", c.CurrentValue)
	}
	if c.RequiredValue != "true" {
		t.Errorf("RequiredValue = %q, want true", c.RequiredValue)
	}
	if !c.HasSafeDefault {
		t.Error("expected HasSafeDefault = true for boolean inversion")
	}
}

func TestDeriveChanges_ContextDependent(t *testing.T) {
	misconfigs := []Misconfiguration{{
		Property:    predicate.NewFieldPath("properties.tls.min_version"),
		ActualValue: "TLSv1.0",
		Operator:    predicate.OpEq,
		UnsafeValue: "TLSv1.0",
	}}

	changes := DeriveChanges(misconfigs)

	if len(changes) != 1 {
		t.Fatalf("len = %d, want 1", len(changes))
	}
	c := changes[0]
	if c.HasSafeDefault {
		t.Error("expected HasSafeDefault = false for non-boolean OpEq")
	}
	// Non-boolean OpEq does not have a unique safe value, but it does
	// have a meaningful constraint: the property must not equal the
	// unsafe value. Surface the constraint instead of leaving
	// RequiredValue blank.
	wantRequired := "any value other than TLSv1.0"
	if c.RequiredValue != wantRequired {
		t.Errorf("RequiredValue = %q, want %q", c.RequiredValue, wantRequired)
	}
	if c.Description == "" || c.Description == "Change properties.tls.min_version from TLSv1.0" {
		t.Errorf("Description = %q, want it to mention moving away from TLSv1.0", c.Description)
	}
}

func TestDeriveChanges_MissingField(t *testing.T) {
	misconfigs := []Misconfiguration{{
		Property:    predicate.NewFieldPath("properties.storage.tags.team"),
		ActualValue: nil,
		Operator:    predicate.OpMissing,
	}}

	changes := DeriveChanges(misconfigs)

	if len(changes) != 1 {
		t.Fatalf("len = %d, want 1", len(changes))
	}
	if changes[0].RequiredValue != "present" {
		t.Errorf("RequiredValue = %q, want present", changes[0].RequiredValue)
	}
}

func TestDeriveChanges_EmptyInput(t *testing.T) {
	changes := DeriveChanges(nil)
	if len(changes) != 0 {
		t.Errorf("expected 0 changes for nil input, got %d", len(changes))
	}
}

// A kind field says which assets a control checks. Changing it would only hide the finding.
func TestFixAdvice_NeverChangesKind(t *testing.T) {
	admin := Misconfiguration{
		Property: predicate.NewFieldPath("properties.identity.policies.has_admin_access"), ActualValue: true,
		Operator: predicate.OpEq, UnsafeValue: true,
	}
	for _, path := range []string{"properties.identity.kind", "properties.m365.identity.kind", "properties.compute.kind", "properties.storage.kind", "properties.network.vpc_endpoint.kind"} {
		for op, unsafe := range map[predicate.Operator]any{
			predicate.OpEq: "user", predicate.OpIn: []any{"user", "role"}, predicate.OpNe: "group",
			predicate.OpPresent: true, predicate.OpMissing: true,
		} {
			kind := Misconfiguration{Property: predicate.NewFieldPath(path), ActualValue: "user", Operator: op, UnsafeValue: unsafe}
			both := []Misconfiguration{kind, admin}
			if got := DeriveChanges(both); len(got) != 1 || got[0].PropertyPath != admin.Property.String() {
				t.Errorf("%s %s: changes = %+v, want only the admin access", path, op, got)
			}
			if got := DeriveDeltas(both); len(got) != 1 || got[0].PropertyPath != "identity.policies.has_admin_access" {
				t.Errorf("%s %s: deltas = %+v, want only the admin access", path, op, got)
			}
		}
	}
}
