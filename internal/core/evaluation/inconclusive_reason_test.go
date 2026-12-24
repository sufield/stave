package evaluation

import "testing"

// A check that ran but could not decide is indeterminate even with no
// missing field: safety is not proven.
func TestInconclusiveReasonIsIndeterminate(t *testing.T) {
	f := Finding{InconclusiveReason: "maximum observation gap 216h0m0s exceeds threshold 12h0m0s"}
	if !f.IsIndeterminate() {
		t.Fatal("finding with an inconclusive reason must be indeterminate")
	}
	if (&Finding{}).IsIndeterminate() {
		t.Fatal("finding with no reason and no evidence must not be indeterminate")
	}
}
