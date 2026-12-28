package reporting

import (
	"slices"
	"testing"

	"github.com/sufield/stave/internal/core/asset"
	"github.com/sufield/stave/internal/core/evaluation"
	"github.com/sufield/stave/internal/core/findings"
	"github.com/sufield/stave/internal/core/kernel"
)

func TestWhyNotFixed(t *testing.T) {
	rule := findings.ChainRule{ChainID: "c", Controls: []kernel.ControlID{"A", "B", "C"}, EscalationThreshold: 2, RequiredControls: []kernel.ControlID{"A"}}
	changed := rule
	changed.RequiredControls = []kernel.ControlID{"C"}
	reordered := rule
	reordered.Controls, reordered.Scope = []kernel.ControlID{"C", "B", "A"}, "asset"
	three := rule
	three.EscalationThreshold = 3
	set := func(controls ...string) map[pair]bool {
		out := map[pair]bool{}
		for _, c := range controls {
			out[pair{c, "x"}] = true
		}
		return out
	}
	for _, tc := range []struct {
		name      string
		saved     *findings.ChainRule
		controls  []string // saved as failing
		violating map[pair]bool
		notYet    map[pair]bool
		now       []findings.ChainRule
		unlisted  bool
		want      string
	}{
		{name: "old file, two still fail", controls: []string{"A", "B", "C"}, violating: set("A", "B"), want: reasonNoRule},
		{name: "old file, one of two still fails", controls: []string{"A", "B"}, violating: set("A")},
		{name: "old file, its only control still fails", controls: []string{"A"}, violating: set("A"), want: reasonNoRule},
		{name: "older file, without controls", want: reasonNoRecord},
		{name: "rule changed", saved: &rule, controls: []string{"A", "B"}, violating: set("A", "B"), now: []findings.ChainRule{changed}, want: reasonChanged},
		{name: "chain removed", saved: &rule, controls: []string{"A", "B"}, violating: set("A", "B"), want: reasonChanged},
		{name: "same rule, resources separated", saved: &rule, controls: []string{"A", "B"}, violating: set("A", "B"), now: []findings.ChainRule{reordered}},
		{name: "required control fixed", saved: &rule, controls: []string{"A", "B", "C"}, violating: set("B", "C")},
		{name: "below a threshold of three", saved: &three, controls: []string{"A", "B", "C"}, violating: set("A", "B")},
		{name: "not yet long enough", saved: &rule, controls: []string{"A", "B"}, notYet: set("A", "B"), want: reasonNotYet},
		{name: "current file without rules", saved: &rule, controls: []string{"A", "B"}, violating: set("A", "B"), unlisted: true, want: reasonNoRules},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := currentState{listed: !tc.unlisted, violating: tc.violating, failing: tc.notYet, rules: tc.now}
			f := BaselineFinding{FindingID: "f", Chain: "c", Rule: tc.saved, Controls: slices.Clone(tc.controls), Assets: []evaluation.SeenAsset{{AssetID: asset.ID("x")}}}
			if got := s.whyNotFixed(f); got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}
