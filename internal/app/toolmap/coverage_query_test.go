package toolmap

import "testing"

// stave-author's `map attack` report reads these query methods.
func TestGapAndCoverageQueries(t *testing.T) {
	covered := Gap{HasChain: true, HasControl: true, ChainIDs: ChainIDs{"c1"}, ControlIDs: ControlIDs{"CTL.A.001"}}
	noControl := Gap{HasChain: true}
	noChain := Gap{HasControl: true}
	neither := Gap{}

	for g, want := range map[*Gap]string{&covered: "covered", &noControl: "no control", &noChain: "no chain", &neither: "no chain, no control"} {
		if got := g.Reason(); got != want {
			t.Errorf("Reason() = %q, want %q", got, want)
		}
	}
	if !covered.IsCovered() || noControl.IsCovered() {
		t.Error("IsCovered must need both a chain and a control")
	}
	if covered.ChainIDs.Len() != 1 || !covered.ChainIDs.Contains("c1") || covered.ChainIDs.Contains("c2") {
		t.Error("ChainIDs Len/Contains wrong")
	}
	if covered.ControlIDs.Len() != 1 || !covered.ControlIDs.Contains("CTL.A.001") || covered.ControlIDs.Contains("CTL.B.001") {
		t.Error("ControlIDs Len/Contains wrong")
	}

	var empty Gaps
	if !empty.IsEmpty() || empty.HasGaps() || empty.Len() != 0 {
		t.Error("empty Gaps queries wrong")
	}

	res := &CoverageResult{Covered: Gaps{covered}, Gaps: Gaps{noControl, noChain}}
	if res.Total() != 3 || !res.HasGaps() || !res.HasCovered() || res.IsFullyCovered() {
		t.Errorf("CoverageResult queries wrong: total=%d", res.Total())
	}
	full := &CoverageResult{Covered: Gaps{covered}}
	if !full.IsFullyCovered() {
		t.Error("no gaps must be fully covered")
	}
	var nilRes *CoverageResult
	if nilRes.Total() != 0 || nilRes.HasGaps() || nilRes.HasCovered() || nilRes.IsFullyCovered() {
		t.Error("nil CoverageResult must report nothing")
	}
}
