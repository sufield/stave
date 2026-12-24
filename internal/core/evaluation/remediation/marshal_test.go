package remediation

import (
	"encoding/json"
	"strings"
	"testing"

	policy "github.com/sufield/stave/internal/core/controldef"
)

// TestMarshalRemediationFieldPresent pins the regression: when
// evaluation.Finding has a custom MarshalJSON, Go's JSON encoder
// promotes that method to the embedding remediation.Finding,
// silently dropping the outer struct's RemediationSpec and
// RemediationPlan fields. The fix is the explicit MarshalJSON on
// remediation.Finding that splices the embedded JSON with the
// outer fields.
func TestMarshalRemediationFieldPresent(t *testing.T) {
	t.Parallel()
	rf := Finding{
		ControlID: "X", AssetID: "Y",
		RemediationSpec: policy.RemediationSpec{Description: "do thing", Action: "run cmd"},
	}
	out, err := json.Marshal(&rf)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"remediation"`, `"do thing"`, `"run cmd"`} {
		if !strings.Contains(string(out), want) {
			t.Errorf("missing %q in JSON: %s", want, out)
		}
	}
}

// TestRemediationFindingRoundtrip pins symmetric encoding: a
// finding's remediation spec survives a marshal/unmarshal round trip.
func TestRemediationFindingRoundtrip(t *testing.T) {
	t.Parallel()
	original := Finding{
		ControlID: "C.1", AssetID: "A.1",
		RemediationSpec: policy.RemediationSpec{Description: "d", Action: "a"},
	}

	raw, err := json.Marshal(&original)
	if err != nil {
		t.Fatal(err)
	}
	var got Finding
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if got.RemediationSpec.Action != "a" || got.RemediationSpec.Description != "d" {
		t.Errorf("remediation roundtrip lost: %+v", got.RemediationSpec)
	}
}
