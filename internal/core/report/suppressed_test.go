package report

import (
	"testing"

	"github.com/sufield/stave/internal/core/evaluation"
	"github.com/sufield/stave/internal/core/evaluation/remediation"
	"github.com/sufield/stave/internal/core/kernel"
)

// An acknowledged finding stays listed but is not a violation: the gate,
// the baseline and the compound-only check must all skip it.
func TestSuppressedFindingsAreNotViolations(t *testing.T) {
	finding := func(ctl string, status evaluation.FindingStatus) remediation.Finding {
		var f remediation.Finding
		f.ControlID, f.AssetID, f.Status = kernel.ControlID("CTL."+ctl+".001"), "a", status
		return f
	}
	acked := &Assessment{Findings: []remediation.Finding{finding("A", evaluation.FindingSuppressed)}}
	if n := acked.ViolationCount(); n != 0 {
		t.Errorf("ViolationCount = %d, want 0", n)
	}
	if n := len(acked.BaselineEntries()); n != 0 {
		t.Errorf("BaselineEntries = %d, want 0", n)
	}

	mixed := &Assessment{
		Findings: []remediation.Finding{finding("A", evaluation.FindingSuppressed), finding("B", evaluation.FindingActive)},
	}
	if n := mixed.ViolationCount(); n != 1 {
		t.Errorf("mixed ViolationCount = %d, want 1", n)
	}
	if n := len(mixed.BaselineEntries()); n != 1 {
		t.Errorf("mixed BaselineEntries = %d, want 1", n)
	}
}
