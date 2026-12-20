package catalogquality

import (
	"testing"

	"github.com/sufield/stave/internal/core/kernel"
)

// stave-author's `controls quality` renderer reads these query methods.
func TestReportQueries(t *testing.T) {
	var r Report
	if r.HasBlindSpots() || r.HasMITREGaps() {
		t.Error("empty report has no blind spots or MITRE gaps")
	}
	r.MITREGaps = AttackStages{kernel.AttackStage("exfiltration")}
	if !r.HasMITREGaps() || r.MITREGaps.Len() != 1 || !r.MITREGaps.Contains("exfiltration") || r.MITREGaps.Contains("impact") {
		t.Error("MITRE gap queries wrong")
	}
	r.OverallPct = 60
	if !r.MeetsCompletenessThreshold(0) || !r.MeetsCompletenessThreshold(60) || r.MeetsCompletenessThreshold(61) {
		t.Error("MeetsCompletenessThreshold wrong")
	}
}
