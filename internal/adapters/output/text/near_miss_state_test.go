package text

import (
	"bytes"
	"strings"
	"testing"

	"github.com/sufield/stave/internal/core/evaluation"
	"github.com/sufield/stave/internal/core/findings"
)

// Only a control that holds may look like a safeguard.
func TestNearMissStateInText(t *testing.T) {
	for state, want := range map[findings.MissingControlState]struct{ concise, detail string }{
		findings.MissingControlHolding:      {"missing: CTL.X\n", "HOLDING (gate preventing full exploitation):\n       ✓ CTL.X\n"},
		findings.MissingControlWithinLimit:  {"missing: CTL.X (within its time limit: already unsafe)\n", "WITHIN LIMIT (already unsafe, and completes this chain after the due date):\n       ! CTL.X\n"},
		findings.MissingControlUndecided:    {"missing: CTL.X (undecided: data is missing)\n", "NOT CHECKED"},
		findings.MissingControlNotEvaluated: {"missing: CTL.X (not evaluated)\n", "NOT EVALUATED"},
	} {
		var concise, detail bytes.Buffer
		writeConciseNearMiss(&drawer{w: &concise}, &evaluation.ComplianceReport{NearMissChains: []findings.NearMissChain{{ChainID: "c", MissingControl: "CTL.X", MissingControlState: state}}})
		writeMissingControl(&drawer{w: &detail}, evaluation.NearMissEntry{MissingControl: "CTL.X", MissingControlState: state})
		if !strings.Contains(concise.String(), want.concise) || !strings.Contains(detail.String(), want.detail) {
			t.Errorf("%s: got:\n%s%s", state, &concise, &detail)
		}
	}
}
