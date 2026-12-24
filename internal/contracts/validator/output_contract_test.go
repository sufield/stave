package validator

import (
	"encoding/json"
	"os"
	"testing"
)

// The out.v0.1 schema types compound findings and reuses finding.v1 for
// findings, while still accepting fields it does not know: a reader built
// on it must not break on a newer file.
func TestValidateAssessment_OutputContract(t *testing.T) {
	raw, err := os.ReadFile("../../../testdata/e2e/e2e-h1-shopify-1295497/expected.out.json")
	if err != nil {
		t.Fatal(err)
	}
	load := func() map[string]any {
		var doc map[string]any
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		return doc
	}

	if err := ValidateAssessment(load()); err != nil {
		t.Fatalf("real apply output must validate: %v", err)
	}

	garbage := load()
	chains, _ := garbage["chain_findings"].([]any)
	if len(chains) == 0 {
		t.Fatal("fixture has no chain_findings")
	}
	chains[0] = map[string]any{"garbage": 1}
	if err := ValidateAssessment(garbage); err == nil {
		t.Fatal(`a chain finding of {"garbage": 1} must be rejected`)
	}

	unknown := load()
	unknown["field_from_a_newer_stave"] = true
	fs, _ := unknown["findings"].([]any)
	if len(fs) == 0 {
		t.Fatal("fixture has no findings")
	}
	fs[0].(map[string]any)["finding_field_from_a_newer_stave"] = 1
	if err := ValidateAssessment(unknown); err != nil {
		t.Fatalf("unknown fields must be accepted: %v", err)
	}
}
