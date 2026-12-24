package attestation

import (
	"testing"
	"time"

	"github.com/sufield/stave/internal/core/findings"
	"github.com/sufield/stave/internal/core/kernel"
)

// A chain open only after is a new chain and a regression; one open only
// before is closed; one open in both is neither.
func TestCompareChains(t *testing.T) {
	kept := findings.CompoundFinding{FindingID: "sha256:kept", ChainID: "c_kept"}
	opened := findings.CompoundFinding{FindingID: "sha256:new", ChainID: "c_new", ControlsFailing: []kernel.ControlID{"CTL.A.001"}}
	closed := findings.CompoundFinding{FindingID: "sha256:old", ChainID: "c_old"}
	res, err := Compare(CompareRequest{
		BaselineChains: []findings.CompoundFinding{kept, closed},
		TargetChains:   []findings.CompoundFinding{kept, opened},
		EvalTime:       time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatal(err)
	}
	a := res.Attestation
	if len(a.NewChains) != 1 || a.NewChains[0].Chain != "c_new" {
		t.Fatalf("new chains = %+v", a.NewChains)
	}
	if len(a.ClosedChains) != 1 || a.ClosedChains[0].Chain != "c_old" {
		t.Fatalf("closed chains = %+v", a.ClosedChains)
	}
	if !res.HasRegressions() {
		t.Fatal("a new chain must count as a regression")
	}
}
