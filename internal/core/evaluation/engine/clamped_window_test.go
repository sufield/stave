package engine

import (
	"context"
	"testing"
	"time"

	"github.com/sufield/stave/internal/core/asset"
	policy "github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/internal/core/evaluation"
)

// Two snapshots with the same captured_at (unsafe, then safe) close a
// zero-length window. That window is unreliable, but it must not hide
// a later exposure: once a new window opens after it, the duration math
// for the open window is sound and a long exposure is a violation.
func TestAssess_EqualTimestampWindowDoesNotHideLaterExposure(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	ctl := newTestControl("CTL.TEST.CLAMP.001").build()
	mk := func(off time.Duration, src string) asset.Snapshot {
		return asset.Snapshot{CapturedAt: base.Add(off), Source: asset.SnapshotSource(src),
			Assets: []asset.Asset{{ID: "a", Type: "s3_bucket"}}}
	}
	// unsafe@0 (a), safe@0 (b), unsafe@24h, unsafe@240h; evaluated at 300h.
	snaps := []asset.Snapshot{mk(0, "a"), mk(0, "b"), mk(24*time.Hour, "a"), mk(240*time.Hour, "a")}
	a := newTestAssessor().withClock(base.Add(300 * time.Hour)).withControls(ctl).build()
	calls := 0
	a.predicateEval = func(_ *policy.ControlDefinition, _ asset.Asset, _ []asset.CloudIdentity) (bool, error) {
		calls++
		return calls != 2, nil
	}

	r, err := a.Assess(context.Background(), snaps)
	if err != nil {
		t.Fatalf("Assess: %v", err)
	}
	if r.Summary.Violations != 1 {
		for _, c := range r.Checks {
			t.Logf("check verdict=%s reason=%s", c.Verdict, c.Reason)
		}
		t.Errorf("Summary.Violations = %d, want 1", r.Summary.Violations)
	}
	for _, c := range r.Checks {
		if c.Verdict == evaluation.VerdictInconclusive {
			t.Errorf("check is INCONCLUSIVE (%s); the open window after the clamp is reliable", c.Reason)
		}
	}
}

// Equal-timestamp unsafe/safe with no later exposure stays inconclusive
// and counts as indeterminate, so the gate does not report it clean.
func TestAssess_EqualTimestampWindowAloneIsIndeterminate(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	ctl := newTestControl("CTL.TEST.CLAMP.002").build()
	mk := func(src string) asset.Snapshot {
		return asset.Snapshot{CapturedAt: base, Source: asset.SnapshotSource(src),
			Assets: []asset.Asset{{ID: "a", Type: "s3_bucket"}}}
	}
	a := newTestAssessor().withClock(base.Add(48 * time.Hour)).withControls(ctl).build()
	calls := 0
	a.predicateEval = func(_ *policy.ControlDefinition, _ asset.Asset, _ []asset.CloudIdentity) (bool, error) {
		calls++
		return calls == 1, nil // unsafe, then safe at the same instant
	}

	r, err := a.Assess(context.Background(), []asset.Snapshot{mk("a"), mk("b")})
	if err != nil {
		t.Fatalf("Assess: %v", err)
	}
	if r.Summary.Indeterminate == 0 {
		t.Errorf("Summary.Indeterminate = 0, want > 0 so the gate exits 5")
	}
}
