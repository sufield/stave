package stave_test

import (
	"context"
	"strings"
	"testing"

	"github.com/sufield/stave/pkg/stave"
)

// ProveUniversal is for library callers outside this repository that bring
// their own solver. These tests stand in a fake solver for theirs.

func proveUniversal(t *testing.T, verdict string) *stave.UniversalSummary {
	t.Helper()
	var calls int
	sum, err := stave.ProveUniversal(context.Background(), stave.ProveUniversalConfig{
		SnapshotsDir: "../../examples/imds-ssrf-chain/fixtures/writeup-config/observations",
		FormulaDir:   "../../data/universals",
		Solver: func(formula string) (string, string) {
			calls++
			if !strings.Contains(formula, "(check-sat)") {
				t.Errorf("solver got a formula without (check-sat)")
			}
			return verdict, ""
		},
	})
	if err != nil {
		t.Fatalf("ProveUniversal: %v", err)
	}
	if calls == 0 || len(sum.Results) == 0 {
		t.Fatalf("solver calls = %d, results = %d; want both > 0", calls, len(sum.Results))
	}
	return sum
}

func TestProveUniversal_UnsatMeansEveryUniversalHolds(t *testing.T) {
	sum := proveUniversal(t, "unsat")
	if !sum.AllHold() || sum.HasViolations() || sum.HasErrors() {
		t.Fatalf("AllHold=%v HasViolations=%v HasErrors=%v; want true,false,false",
			sum.AllHold(), sum.HasViolations(), sum.HasErrors())
	}
	for _, r := range sum.Results {
		if r.Error == "" && !r.Verdict.IsHolds() {
			t.Errorf("%s: verdict %q, want holds", r.ID, r.Verdict)
		}
	}
}

func TestProveUniversal_SatMeansViolated(t *testing.T) {
	sum := proveUniversal(t, "sat")
	if sum.AllHold() || !sum.HasViolations() {
		t.Fatalf("AllHold=%v HasViolations=%v; want false,true", sum.AllHold(), sum.HasViolations())
	}
}

func TestProveUniversal_NoSolverIsAnError(t *testing.T) {
	_, err := stave.ProveUniversal(context.Background(), stave.ProveUniversalConfig{FormulaDir: "../../data/universals"})
	if err == nil || !strings.Contains(err.Error(), "ExportUniversalSMT") {
		t.Fatalf("err = %v; want an error pointing at ExportUniversalSMT", err)
	}
}
