package evaluation

import (
	"encoding/json"
	"strings"
	"testing"

	policy "github.com/sufield/stave/internal/core/controldef"
)

// TestFindingMarshalRoundtrip pins the shadow struct: the private
// lifecycle fields read from and write to their lifecycle_* JSON tags.
func TestFindingMarshalRoundtrip(t *testing.T) {
	t.Parallel()
	in := `{"finding_id":"F","control_id":"CTL.X.001","asset_id":"arn:test",` +
		`"lifecycle_deadline":"2027-01-31","lifecycle_days_remaining":5,` +
		`"lifecycle_escalated_severity":"high"}`
	var f Finding
	if err := json.Unmarshal([]byte(in), &f); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if dl, ok := f.LifecycleDeadline(); !ok || dl != "2027-01-31" {
		t.Errorf("deadline = (%q, %v), want (2027-01-31, true)", dl, ok)
	}
	if days, ok := f.LifecycleDaysRemaining(); !ok || days != 5 {
		t.Errorf("days remaining = (%d, %v), want (5, true)", days, ok)
	}
	if got := f.LifecycleEscalatedSeverityValue(); got != policy.SeverityHigh {
		t.Errorf("escalated severity = %v, want high", got)
	}

	raw, err := json.Marshal(&f)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	for _, want := range []string{
		`"lifecycle_deadline":"2027-01-31"`,
		`"lifecycle_days_remaining":5`,
		`"lifecycle_escalated_severity":"high"`,
	} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("marshal output missing %q\nfull: %s", want, raw)
		}
	}
}
