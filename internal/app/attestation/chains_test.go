package attestation

import (
	"strings"
	"testing"
	"time"

	"github.com/sufield/stave/internal/core/asset"
	"github.com/sufield/stave/internal/core/evaluation"
	"github.com/sufield/stave/internal/core/findings"
	"github.com/sufield/stave/internal/core/kernel"
	"github.com/sufield/stave/internal/core/report"
)

// TestCompareChains sorts one chain that was open before. It needs two of its
// three controls to fail.
func TestCompareChains(t *testing.T) {
	const box = asset.ID("box")
	chain := findings.CompoundFinding{
		FindingID: "sha256:c", ChainID: "c", AssetID: box, EscalationThreshold: 2,
		ControlsFailing:   []kernel.ControlID{"CTL.A.001", "CTL.B.001"},
		MissingSafeguards: []kernel.ControlID{"CTL.C.001"},
	}
	requires := chain
	requires.RequiredFixes = []kernel.ControlID{"CTL.A.001"}
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

	for _, tc := range []struct {
		name string
		// verdicts of controls A, B and C: p(ass), f(ail), u(ndecided), -(not checked)
		verdicts string
		before   findings.CompoundFinding
		open     bool // still in the target
		unseen   bool
		want     string
		exit3    bool
	}{
		{name: "one of two passes", verdicts: "pup", before: chain, want: "closed"},
		{name: "one passes, two undecided", verdicts: "puu", before: chain, want: "undecided"},
		{name: "one fails, one undecided", verdicts: "fup", before: chain, want: "undecided"},
		{name: "the required one passes", verdicts: "puu", before: requires, want: "closed"},
		{name: "no longer checked", verdicts: "---", before: chain, want: "undecided"},
		{name: "open", verdicts: "ffp", before: chain, open: true, want: "open", exit3: true},
		{name: "open, not seen", verdicts: "ffp", before: chain, open: true, unseen: true, want: "not seen"},
		{name: "gone, not seen", verdicts: "---", before: chain, unseen: true, want: "not seen"},
		{name: "new", verdicts: "ffp", open: true, want: "new", exit3: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before, target := reportWith(nil), reportWith(nil)
			if tc.before.FindingID != "" {
				before.ChainFindings = []findings.CompoundFinding{tc.before}
			}
			if tc.open {
				target.ChainFindings = []findings.CompoundFinding{chain}
			}
			for i, control := range []kernel.ControlID{"CTL.A.001", "CTL.B.001", "CTL.C.001"} {
				check := evaluation.ResourceCheck{ControlID: control, AssetID: box}
				switch tc.verdicts[i] {
				case 'p':
					check.Verdict = evaluation.VerdictPass
				case 'u':
					check.Verdict = evaluation.VerdictInconclusive
				case 'f': // as a marker: a violation would decide the exit code by itself
					target.MarkerFindings = append(target.MarkerFindings, evaluation.Finding{ControlID: control, AssetID: box})
					continue
				default:
					continue
				}
				target.Checks = append(target.Checks, check)
			}
			req := CompareRequest{Baseline: before, Target: target, EvalTime: at}
			if tc.unseen {
				req.Unseen = map[asset.ID]time.Time{box: at}
			}
			res, err := Compare(req)
			if err != nil {
				t.Fatal(err)
			}
			a := res.Attestation
			var got []string
			for name, list := range map[string][]report.AttestationChainEntry{
				"new": a.NewChains, "closed": a.ClosedChains, "open": a.OpenChains, "not seen": a.NotSeenChains, "undecided": a.UndecidedChains,
			} {
				for range list {
					got = append(got, name)
				}
			}
			if strings.Join(got, ",") != tc.want {
				t.Errorf("chain is %v, want %s", got, tc.want)
			}
			if res.HasViolations() != tc.exit3 || res.HasUnproven() != (tc.want == "undecided" || tc.want == "not seen") {
				t.Errorf("violations %v, unproven %v", res.HasViolations(), res.HasUnproven())
			}
		})
	}
}
