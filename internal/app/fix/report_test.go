package fix

import (
	"testing"
	"time"

	"github.com/sufield/stave/internal/core/ports"
	"github.com/sufield/stave/internal/core/report"
)

func TestBuildReport(t *testing.T) {
	clock := ports.FixedClock(time.Date(2026, 1, 11, 0, 0, 0, 0, time.UTC))
	req := LoopRequest{BeforeDir: "./before", AfterDir: "./after", MaxUnsafeDuration: 7 * 24 * time.Hour}
	v := report.Attestation{
		Run:     report.AttestationRunInfo{EvalTime: time.Date(2026, 1, 11, 0, 0, 0, 0, time.UTC), BeforeSnapshots: 2, AfterSnapshots: 2},
		Summary: report.AttestationSummary{PreviousViolations: 2, CurrentViolations: 1, Remediated: 1, Open: 1},
	}

	got := BuildReport(req, clock, &v, LoopArtifacts{})
	if got.Passed {
		t.Fatal("expected report to fail when remaining findings exist")
	}
	if got.MaxUnsafeDuration != "168h0m0s" {
		t.Fatalf("unexpected max_unsafe: %s", got.MaxUnsafeDuration)
	}
	if got.Verification.Open != 1 {
		t.Fatalf("unexpected remaining count: %d", got.Verification.Open)
	}
}
