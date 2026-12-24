package evaluation

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/sufield/stave/internal/core/kernel"
	"github.com/sufield/stave/internal/core/predicate"
)

// --- RemediationAction.CanonicalKey ---

func TestRemediationAction_CanonicalKey(t *testing.T) {
	a := RemediationAction{
		ActionType: ActionSet,
		Path:       predicate.NewFieldPath("security_posture.block_public_access"),
		Value:      true,
	}
	key := a.CanonicalKey()
	if key == "" {
		t.Fatal("CanonicalKey should not be empty")
	}
	// Key must contain the action type and path.
	if !strings.Contains(key, "set") {
		t.Errorf("key should contain action type 'set': %q", key)
	}
	if !strings.Contains(key, "security_posture.block_public_access") {
		t.Errorf("key should contain path: %q", key)
	}
}

func TestRemediationAction_CanonicalKey_Deterministic(t *testing.T) {
	a := RemediationAction{
		ActionType: ActionSet,
		Path:       predicate.NewFieldPath("x"),
		Value:      false,
	}
	k1 := a.CanonicalKey()
	k2 := a.CanonicalKey()
	if k1 != k2 {
		t.Errorf("CanonicalKey not deterministic: %q vs %q", k1, k2)
	}
}

func TestRemediationAction_CanonicalKey_Format(t *testing.T) {
	// Key format is: "<action_type>|<path>|<json_value>"
	a := RemediationAction{
		ActionType: ActionSet,
		Path:       predicate.NewFieldPath("foo"),
		Value:      42,
	}
	key := a.CanonicalKey()
	valJSON, _ := json.Marshal(42)
	expected := "set|foo|" + string(valJSON)
	if key != expected {
		t.Errorf("CanonicalKey = %q, want %q", key, expected)
	}
}

func TestRemediationAction_CanonicalKey_NilValue(t *testing.T) {
	a := RemediationAction{
		ActionType: ActionSet,
		Path:       predicate.NewFieldPath("bar"),
		Value:      nil,
	}
	key := a.CanonicalKey()
	if !strings.Contains(key, "null") {
		t.Errorf("nil value should serialize to 'null': %q", key)
	}
}

// --- ComputeFingerprint (via RemediationPlan) ---

func TestComputeFingerprint_CanonicalKey_UsedForHashing(t *testing.T) {
	// Two plans with same actions in different order should produce the same fingerprint.
	d := stubDigester{}
	plan1 := &RemediationPlan{
		Actions: []RemediationAction{
			{ActionType: ActionSet, Path: predicate.NewFieldPath("a"), Value: true},
			{ActionType: ActionSet, Path: predicate.NewFieldPath("b"), Value: false},
		},
	}
	plan2 := &RemediationPlan{
		Actions: []RemediationAction{
			{ActionType: ActionSet, Path: predicate.NewFieldPath("b"), Value: false},
			{ActionType: ActionSet, Path: predicate.NewFieldPath("a"), Value: true},
		},
	}
	plan1.ComputeFingerprint(d)
	plan2.ComputeFingerprint(d)
	if plan1.ActionsFingerprint != plan2.ActionsFingerprint {
		t.Errorf("different action order should produce same fingerprint: %q vs %q",
			plan1.ActionsFingerprint, plan2.ActionsFingerprint)
	}
}

// stubDigester is a test double for ports.Digester.
type stubDigester struct{}

func (stubDigester) Digest(parts []string, sep byte) kernel.Digest {
	var b strings.Builder
	for i, p := range parts {
		if i > 0 {
			b.WriteByte(sep)
		}
		b.WriteString(p)
	}
	// Return a 24-char digest so [:16] slice works.
	padded := b.String() + "000000000000000000000000"
	return kernel.Digest(padded[:24])
}
