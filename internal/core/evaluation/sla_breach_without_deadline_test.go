package evaluation

import "testing"

// A saved evaluation that records a breach without a deadline (degraded
// mode, or an older writer) must still count as breached. Rehydrating
// it used to clear the breach, so it vanished from SLA rollups.
func TestRehydrateSLA_BreachWithoutDeadlineStaysBreached(t *testing.T) {
	var f Finding
	f.RehydrateSLA(SLAState{Breached: true})

	if !f.IsAnyBreach() {
		t.Fatal("IsAnyBreach = false, want true: the breach was dropped")
	}
	if got := f.SLAContribution(); got.Breached != 1 || got.Detected != 1 {
		t.Errorf("SLAContribution = %+v, want Detected=1 Breached=1", got)
	}
}

// The JSON loader and RehydrateSLA must agree on the same input.
func TestUnmarshalAndRehydrateAgreeOnBreachWithoutDeadline(t *testing.T) {
	var fromJSON Finding
	if err := fromJSON.UnmarshalJSON([]byte(`{"sla_breached":true}`)); err != nil {
		t.Fatal(err)
	}
	var rehydrated Finding
	rehydrated.RehydrateSLA(SLAState{Breached: true})
	if fromJSON.SLAContribution() != rehydrated.SLAContribution() {
		t.Errorf("JSON %+v vs Rehydrate %+v", fromJSON.SLAContribution(), rehydrated.SLAContribution())
	}
}
