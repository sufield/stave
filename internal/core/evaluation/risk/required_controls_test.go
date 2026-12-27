package risk

import (
	"fmt"
	"testing"

	policy "github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/internal/core/kernel"
)

// A chain fires when its threshold is reached and every required control
// fails. R is required here; X, Y and Z are not. The threshold is 2.
func TestRequiredControls(t *testing.T) {
	ids := func(s string) (out []kernel.ControlID) {
		for _, c := range s {
			out = append(out, kernel.ControlID(c))
		}
		return out
	}
	for _, tc := range []struct {
		name               string
		required           string
		failing, undecided string
		fired, unchecked   bool
		nearMiss           string // missing controls, one near miss each
		fix                string // FixGuidance of the finding
	}{
		{name: "required control fails", required: "R", failing: "RX", fired: true, fix: "any of: R, X"},
		{name: "threshold reached without it", required: "R", failing: "XY", nearMiss: "R"},
		{name: "every other control fails", required: "R", failing: "XYZ", nearMiss: "R"},
		{name: "one short of the threshold, and it is missing", required: "R", failing: "X", nearMiss: "R"},
		{name: "only the required control fails", required: "R", failing: "R", nearMiss: "XYZ"},
		{name: "one required fix, or two others", required: "R", failing: "RXY", fired: true, fix: "any of: R, or at least 2 of: X, Y"},
		{name: "undecided, threshold reached", required: "R", failing: "XY", undecided: "R", unchecked: true, nearMiss: "R"},
		{name: "undecided, completes the threshold", required: "R", failing: "X", undecided: "R", unchecked: true, nearMiss: "R"},
		{name: "passed, others undecided", required: "R", failing: "X", undecided: "YZ", nearMiss: "R"},
		{name: "two required, one missing", required: "RX", failing: "RY", nearMiss: "X"},
		{name: "two required, both missing", required: "RX", failing: "YZ"},
		{name: "two required, one undecided and one passed", required: "RX", failing: "YZ", undecided: "R"},
		{name: "no required control, as before", failing: "XY", fired: true, fix: "any of: X, Y"},
		{name: "no required control, one short", failing: "X", undecided: "Y", unchecked: true, nearMiss: "RYZ"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			chain := policy.ChainDefinition{ID: "c", ControlIDs: ids("RXYZ"), RequiredControls: ids(tc.required), EscalationThreshold: 2, CompoundSeverity: policy.SeverityHigh}
			chains := []policy.ChainDefinition{chain}
			failures := failingControls("a", ids(tc.failing)...)
			undecided := map[FailingControl][]string{}
			for _, u := range failingControls("a", ids(tc.undecided)...) {
				undecided[u] = []string{"f"}
			}
			fired := DetectChains(failures, chains, nil, nil)
			if (len(fired) == 1) != tc.fired {
				t.Errorf("fired %d, want %v", len(fired), tc.fired)
			}
			if tc.fired && len(fired) == 1 && fired[0].FixGuidance() != tc.fix {
				t.Errorf("fix %q, want %q", fired[0].FixGuidance(), tc.fix)
			}
			if got := DetectUncheckedChains(failures, undecided, chains, nil); (len(got) == 1) != tc.unchecked {
				t.Errorf("unchecked %v, want %v", got, tc.unchecked)
			}
			var missing string
			for _, nm := range DetectNearMisses(failures, chains, nil, nil) {
				missing += string(nm.MissingControl)
			}
			if missing != tc.nearMiss {
				t.Errorf("near misses for %q, want %q", missing, tc.nearMiss)
			}
		})
	}
}

// A marker records a fact, such as "holds PHI". Nobody fixes it, and a chain
// whose required fact is false does not apply, so it is not a near miss.
func TestRequiredMarker(t *testing.T) {
	chains := []policy.ChainDefinition{{ID: "c", ControlIDs: []kernel.ControlID{"M", "X", "Y"}, RequiredControls: []kernel.ControlID{"M"}, EscalationThreshold: 2}}
	lookup := map[kernel.ControlID]*policy.ControlDefinition{"M": {ID: "M", Type: policy.TypeMarker}, "X": {ID: "X"}, "Y": {ID: "Y"}}
	for failing, want := range map[string]string{"MX": "any of: X", "MXY": "at least 2 of: X, Y"} {
		var ids []kernel.ControlID
		for _, c := range failing {
			ids = append(ids, kernel.ControlID(c))
		}
		if got := DetectChains(failingControls("a", ids...), chains, lookup, nil); len(got) != 1 || got[0].FixGuidance() != want {
			t.Errorf("%s: %s, want fix %q", failing, fmt.Sprint(got), want)
		}
	}
	if got := DetectNearMisses(failingControls("a", "X", "Y"), chains, lookup, nil); len(got) != 0 {
		t.Errorf("near misses %v, want none", got)
	}
}
