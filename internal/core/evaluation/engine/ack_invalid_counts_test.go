package engine

import (
	"context"
	"testing"
	"time"

	policy "github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/internal/core/evaluation"
	"github.com/sufield/stave/internal/core/kernel"
)

// An acknowledgment that expired, or whose compensating control is
// failing, does not hide the finding: it stays an active violation, so
// the run stays non-compliant and the CLI exits 3, not 0. The
// suppression note is kept for display.
func TestAssess_InvalidAcknowledgmentStillCountsAsViolation(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	now := base.Add(48 * time.Hour)

	cases := map[string]policy.AcknowledgmentRule{
		"expired": {
			ControlID: "CTL.TEST.ACK.001", AssetID: "a",
			Rationale: "temporary", AcknowledgedBy: "ops@example.com",
			AcknowledgedDate: "2025-06-01", ExpiryDate: "2025-12-31",
		},
		"compensating control not evaluated": {
			ControlID: "CTL.TEST.ACK.001", AssetID: "a",
			Rationale: "compensated", AcknowledgedBy: "ops@example.com",
			AcknowledgedDate:     "2025-06-01",
			CompensatingControls: []kernel.ControlID{"CTL.TEST.MISSING.001"},
		},
	}
	for name, rule := range cases {
		t.Run(name, func(t *testing.T) {
			ctl := newTestControl("CTL.TEST.ACK.001").build()
			snaps := newLifecycleBuilder(base).at(0, "a").at(24*time.Hour, "a").build()
			a := newTestAssessor().withClock(now).withControls(ctl).alwaysUnsafe().build()
			WithAcknowledgments(policy.NewAcknowledgmentConfig([]policy.AcknowledgmentRule{rule}))(a)

			r, err := a.Assess(context.Background(), snaps)
			if err != nil {
				t.Fatalf("Assess: %v", err)
			}
			if r.SecurityState != evaluation.StateNonCompliant {
				t.Errorf("SecurityState = %s, want %s", r.SecurityState, evaluation.StateNonCompliant)
			}
			if len(r.Findings) != 1 {
				t.Fatalf("findings = %d, want 1", len(r.Findings))
			}
			f := r.Findings[0]
			if f.Status != evaluation.FindingActive {
				t.Errorf("finding status = %s, want %s", f.Status, evaluation.FindingActive)
			}
			if f.Suppression == nil || f.Suppression.Valid {
				t.Errorf("suppression note = %+v, want present and invalid", f.Suppression)
			}
		})
	}
}

// A valid acknowledgment still suppresses the finding.
func TestAssess_ValidAcknowledgmentSuppresses(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	ctl := newTestControl("CTL.TEST.ACK.002").build()
	snaps := newLifecycleBuilder(base).at(0, "a").at(24*time.Hour, "a").build()
	a := newTestAssessor().withClock(base.Add(48 * time.Hour)).withControls(ctl).alwaysUnsafe().build()
	WithAcknowledgments(policy.NewAcknowledgmentConfig([]policy.AcknowledgmentRule{{
		ControlID: "CTL.TEST.ACK.002", AssetID: "a",
		Rationale: "accepted", AcknowledgedBy: "ops@example.com",
		AcknowledgedDate: "2025-06-01", ExpiryDate: "2026-12-31",
	}}))(a)

	r, err := a.Assess(context.Background(), snaps)
	if err != nil {
		t.Fatalf("Assess: %v", err)
	}
	if r.SecurityState == evaluation.StateNonCompliant {
		t.Errorf("SecurityState = %s, want not %s", r.SecurityState, evaluation.StateNonCompliant)
	}
}
