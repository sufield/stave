package engine

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/sufield/stave/internal/core/asset"
	policy "github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/internal/core/evaluation"
)

// A predicate that errors on every snapshot (e.g. `retention_days lt 30`
// against a string or null value) never proved the asset safe. It must
// not come back as PASS with HIGH confidence, and the run must count it
// as indeterminate so the CLI exits 5 instead of 0.
func TestAssess_PredicateErrorOnEverySnapshotIsInconclusive(t *testing.T) {
	for _, typ := range []policy.ControlType{policy.TypeUnsafeState, policy.TypeUnsafeDuration, policy.TypeUnsafeRecurrence} {
		t.Run(typ.String(), func(t *testing.T) { assertEvalErrorInconclusive(t, typ) })
	}
}

func assertEvalErrorInconclusive(t *testing.T, typ policy.ControlType) {
	t.Helper()
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	ctl := newTestControl("CTL.TEST.EVALERR.001").typed(typ).build()
	if typ == policy.TypeUnsafeRecurrence {
		ctl.Params = policy.NewParams(map[string]any{"recurrence_threshold": 2, "window_days": 30})
	}
	snaps := newLifecycleBuilder(base).at(0, "a").at(24*time.Hour, "a").build()
	a := newTestAssessor().withClock(base.Add(48 * time.Hour)).withControls(ctl).build()
	a.predicateEval = func(_ *policy.ControlDefinition, _ asset.Asset, _ []asset.CloudIdentity) (bool, error) {
		return false, errors.New("no such overload")
	}

	r, err := a.Assess(context.Background(), snaps)
	if err != nil {
		t.Fatalf("Assess: %v", err)
	}
	if len(r.Checks) == 0 {
		t.Fatal("expected a check for the asset")
	}
	for _, c := range r.Checks {
		if c.Verdict != evaluation.VerdictInconclusive {
			t.Errorf("check %s/%s verdict = %s (%s), want %s",
				c.ControlID, c.AssetID, c.Verdict, c.Confidence, evaluation.VerdictInconclusive)
		}
	}
	if r.Summary.Indeterminate == 0 {
		t.Errorf("Summary.Indeterminate = 0, want > 0 so the gate exits 5")
	}
}

// One erroring snapshot among real answers keeps the real verdict: the
// asset was proven safe (or unsafe) by the snapshots that evaluated.
func TestAssess_PredicateErrorOnSomeSnapshotsKeepsRealVerdict(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	ctl := newTestControl("CTL.TEST.EVALERR.002").build()
	snaps := newLifecycleBuilder(base).at(0, "a").at(24*time.Hour, "a").build()
	a := newTestAssessor().withClock(base.Add(48 * time.Hour)).withControls(ctl).build()
	calls := 0
	a.predicateEval = func(_ *policy.ControlDefinition, _ asset.Asset, _ []asset.CloudIdentity) (bool, error) {
		calls++
		if calls == 1 {
			return false, errors.New("no such overload")
		}
		return false, nil // safe
	}

	r, err := a.Assess(context.Background(), snaps)
	if err != nil {
		t.Fatalf("Assess: %v", err)
	}
	for _, c := range r.Checks {
		if c.Verdict != evaluation.VerdictPass {
			t.Errorf("check %s/%s verdict = %s, want %s", c.ControlID, c.AssetID, c.Verdict, evaluation.VerdictPass)
		}
	}
	if r.Summary.Indeterminate != 0 {
		t.Errorf("Summary.Indeterminate = %d, want 0", r.Summary.Indeterminate)
	}
}
