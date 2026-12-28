package controldef

import (
	"testing"

	"github.com/sufield/stave/internal/core/kernel"
)

func TestChainDefinition_Validate(t *testing.T) {
	valid := ChainDefinition{
		ID:                  "public_phi_exposure",
		Description:         "PHI data reachable from public internet",
		ControlIDs:          []kernel.ControlID{"CTL.S3.PUBLIC.001", "CTL.S3.ENCRYPT.001"},
		EscalationThreshold: 2,
		CompoundSeverity:    SeverityCritical,
	}
	if err := valid.Validate(); err != nil {
		t.Errorf("valid chain failed: %v", err)
	}

	tests := []struct {
		name  string
		chain ChainDefinition
		want  string
	}{
		{"missing id", ChainDefinition{ControlIDs: []kernel.ControlID{"A", "B"}, EscalationThreshold: 1}, "missing id"},
		{"too few controls", ChainDefinition{ID: "x", ControlIDs: []kernel.ControlID{"A"}, EscalationThreshold: 1}, "at least 2"},
		{"threshold zero", ChainDefinition{ID: "x", ControlIDs: []kernel.ControlID{"A", "B"}, EscalationThreshold: 0}, "must be >= 1"},
		{"threshold exceeds", ChainDefinition{ID: "x", ControlIDs: []kernel.ControlID{"A", "B"}, EscalationThreshold: 5}, "escalation_threshold (5) > control count (2)"},
		{"invalid scope", ChainDefinition{ID: "x", ControlIDs: []kernel.ControlID{"A", "B"}, EscalationThreshold: 1, Scope: "invalid"}, "invalid scope"},
		{"linked_by_id not in the list", ChainDefinition{ID: "x", ControlIDs: []kernel.ControlID{"A", "B"}, LinkedByID: []kernel.ControlID{"C"}, ScopeField: "properties.f", EscalationThreshold: 1}, "linked_by_id names C"},
		{"linked_by_id without a scope_field", ChainDefinition{ID: "x", ControlIDs: []kernel.ControlID{"A", "B"}, LinkedByID: []kernel.ControlID{"A"}, EscalationThreshold: 1}, "linked_by_id names A"},
		{"required control not in the list", ChainDefinition{ID: "x", ControlIDs: []kernel.ControlID{"A", "B"}, RequiredControls: []kernel.ControlID{"C"}, EscalationThreshold: 1}, "required control C is not in controls"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.chain.Validate()
			if err == nil {
				t.Fatal("expected error")
			}
			if !containsStr(err.Error(), tt.want) {
				t.Errorf("error %q does not contain %q", err, tt.want)
			}
		})
	}
}

// testRegistry is the test-local capability vocabulary. The core
// engine no longer ships a vocabulary; tests declare exactly the
// capabilities they exercise so the test never depends on the
// catalog layer.
var testRegistry = CapabilitySet{
	"internet_access":      {},
	"iam_credential_theft": {},
	"network_access_ec2":   {},
}

func TestChainDefinition_Validate_ValidCapabilities(t *testing.T) {
	c := ChainDefinition{
		ID:                  "test_chain",
		ControlIDs:          []kernel.ControlID{"CTL.A.001", "CTL.A.002"},
		EscalationThreshold: 2,
		CompoundSeverity:    SeverityHigh,
		Preconditions:       []string{"internet_access"},
		Postconditions:      []string{"iam_credential_theft", "network_access_ec2"},
	}
	if err := c.Validate(); err != nil {
		t.Errorf("valid chain should pass structural validation: %v", err)
	}
	if err := c.ValidateCapabilities(testRegistry); err != nil {
		t.Errorf("valid chain should pass capability validation: %v", err)
	}
}

func TestChainDefinition_Validate_InvalidCapability(t *testing.T) {
	c := ChainDefinition{
		ID:                  "test_chain",
		ControlIDs:          []kernel.ControlID{"CTL.A.001", "CTL.A.002"},
		EscalationThreshold: 2,
		CompoundSeverity:    SeverityHigh,
		Preconditions:       []string{"totally_fake_capability"},
	}
	if err := c.ValidateCapabilities(testRegistry); err == nil {
		t.Fatal("expected error for invalid precondition capability")
	}

	c2 := ChainDefinition{
		ID:                  "test_chain",
		ControlIDs:          []kernel.ControlID{"CTL.A.001", "CTL.A.002"},
		EscalationThreshold: 2,
		CompoundSeverity:    SeverityHigh,
		Postconditions:      []string{"nonexistent_cap"},
	}
	if err := c2.ValidateCapabilities(testRegistry); err == nil {
		t.Fatal("expected error for invalid postcondition capability")
	}
}

func TestChainDefinition_ValidateCapabilities_NilRegistryAllowsAll(t *testing.T) {
	c := ChainDefinition{
		ID:                  "test_chain",
		ControlIDs:          []kernel.ControlID{"CTL.A.001", "CTL.A.002"},
		EscalationThreshold: 2,
		CompoundSeverity:    SeverityHigh,
		Preconditions:       []string{"anything", "really"},
	}
	if err := c.ValidateCapabilities(nil); err != nil {
		t.Errorf("nil registry should skip capability validation: %v", err)
	}
}

func TestValidateChainRefs_AllPresent(t *testing.T) {
	chains := []ChainDefinition{{
		ID:         "chain_a",
		ControlIDs: []kernel.ControlID{"CTL.A.001", "CTL.A.002"},
	}}
	catalog := []ControlDefinition{{ID: "CTL.A.001"}, {ID: "CTL.A.002"}}
	if issues := ValidateChainRefs(chains, catalog); len(issues) != 0 {
		t.Fatalf("expected no issues, got %+v", issues)
	}
}

func TestValidateChainRefs_MissingRefs(t *testing.T) {
	chains := []ChainDefinition{{
		ID:         "chain_a",
		ControlIDs: []kernel.ControlID{"CTL.A.001", "CTL.A.MISSING", "CTL.B.MISSING"},
	}, {
		ID:         "chain_b",
		ControlIDs: []kernel.ControlID{"CTL.A.001"},
	}}
	catalog := []ControlDefinition{{ID: "CTL.A.001"}}

	issues := ValidateChainRefs(chains, catalog)
	if len(issues) != 1 {
		t.Fatalf("want 1 issue, got %d: %+v", len(issues), issues)
	}
	if issues[0].ChainID != "chain_a" {
		t.Errorf("ChainID: got %q, want %q", issues[0].ChainID, "chain_a")
	}
	want := []kernel.ControlID{"CTL.A.MISSING", "CTL.B.MISSING"}
	if len(issues[0].MissingControl) != len(want) {
		t.Fatalf("MissingControl length: got %d, want %d", len(issues[0].MissingControl), len(want))
	}
	for i, id := range want {
		if issues[0].MissingControl[i] != id {
			t.Errorf("MissingControl[%d]: got %q, want %q", i, issues[0].MissingControl[i], id)
		}
	}
}

func TestValidateChainRefs_EmptyInput(t *testing.T) {
	if issues := ValidateChainRefs(nil, nil); issues != nil {
		t.Errorf("expected nil on empty input, got %+v", issues)
	}
}

// TestChainDefinition_ScopeFieldOptional confirms that ScopeField
// is optional — a chain with the field unset still passes
// structural validation. (The field is purely additive: when empty,
// the chain engine groups by asset.ID; when set, by the resolved
// property value.)
func TestChainDefinition_ScopeFieldOptional(t *testing.T) {
	withoutScope := ChainDefinition{
		ID:                  "no_scope",
		ControlIDs:          []kernel.ControlID{"A", "B"},
		EscalationThreshold: 2,
		CompoundSeverity:    SeverityHigh,
	}
	if err := withoutScope.Validate(); err != nil {
		t.Errorf("chain without scope_field should validate: %v", err)
	}

	withScope := ChainDefinition{
		ID:                  "with_scope",
		ControlIDs:          []kernel.ControlID{"A", "B"},
		EscalationThreshold: 2,
		CompoundSeverity:    SeverityHigh,
		ScopeField:          "properties.identity.cognito.user_pool_id",
	}
	if err := withScope.Validate(); err != nil {
		t.Errorf("chain with scope_field should validate: %v", err)
	}
}

func TestChainDefinition_HasScopeField(t *testing.T) {
	var nilChain *ChainDefinition
	if nilChain.HasScopeField() {
		t.Error("nil chain should not have scope field")
	}

	emptyChain := &ChainDefinition{}
	if emptyChain.HasScopeField() {
		t.Error("empty chain should not have scope field")
	}

	chainWithScope := &ChainDefinition{ScopeField: "properties.identity.cognito.user_pool_id"}
	if !chainWithScope.HasScopeField() {
		t.Error("chain with ScopeField should return true")
	}
}

func TestChainDefinition_IsScopeGrouped(t *testing.T) {
	var nilChain *ChainDefinition
	if nilChain.IsScopeGrouped() {
		t.Error("nil chain should not be scope grouped")
	}

	emptyChain := &ChainDefinition{}
	if emptyChain.IsScopeGrouped() {
		t.Error("empty chain should not be scope grouped")
	}

	chainAssetScope := &ChainDefinition{Scope: ScopeAsset}
	if chainAssetScope.IsScopeGrouped() {
		t.Error("chain with explicit asset scope should not be scope grouped")
	}

	chainWithScopeField := &ChainDefinition{ScopeField: "properties.identity.cognito.user_pool_id"}
	if !chainWithScopeField.IsScopeGrouped() {
		t.Error("chain with ScopeField should be scope grouped")
	}

	chainGlobal := &ChainDefinition{Scope: ScopeGlobal}
	if !chainGlobal.IsScopeGrouped() {
		t.Error("chain with global scope should be scope grouped")
	}

	chainAccount := &ChainDefinition{Scope: ScopeAccount}
	if !chainAccount.IsScopeGrouped() {
		t.Error("chain with account scope should be scope grouped")
	}
}

func TestChainDefinition_HasInvalidScope(t *testing.T) {
	var nilChain *ChainDefinition
	if nilChain.HasInvalidScope() {
		t.Error("nil chain should not report invalid scope")
	}

	emptyScope := &ChainDefinition{}
	if emptyScope.HasInvalidScope() {
		t.Error("chain without explicit scope should not report invalid scope")
	}

	validAsset := &ChainDefinition{Scope: ScopeAsset}
	if validAsset.HasInvalidScope() {
		t.Error("chain with ScopeAsset should not report invalid scope")
	}

	validGlobal := &ChainDefinition{Scope: ScopeGlobal}
	if validGlobal.HasInvalidScope() {
		t.Error("chain with ScopeGlobal should not report invalid scope")
	}

	validAccount := &ChainDefinition{Scope: ScopeAccount}
	if validAccount.HasInvalidScope() {
		t.Error("chain with ScopeAccount should not report invalid scope")
	}

	invalidScope := &ChainDefinition{Scope: "unrecognized"}
	if !invalidScope.HasInvalidScope() {
		t.Error("chain with unrecognized scope should report invalid scope")
	}
}

func TestChainScope_IsValid(t *testing.T) {
	tests := []struct {
		scope ChainScope
		want  bool
	}{
		{ScopeAsset, true},
		{ScopeGlobal, true},
		{ScopeAccount, true},
		{ChainScope(""), false},
		{ChainScope("invalid"), false},
		{ChainScope("ASSET"), false},
	}

	for _, tt := range tests {
		t.Run(string(tt.scope), func(t *testing.T) {
			if got := tt.scope.IsValid(); got != tt.want {
				t.Errorf("ChainScope(%q).IsValid() = %v, want %v", tt.scope, got, tt.want)
			}
		})
	}
}

func containsStr(s, substr string) bool {
	return len(s) >= len(substr) && (s == substr || s != "" && containsSubstring(s, substr))
}

func containsSubstring(s, sub string) bool {
	for i := 0; i <= len(s)-len(sub); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
