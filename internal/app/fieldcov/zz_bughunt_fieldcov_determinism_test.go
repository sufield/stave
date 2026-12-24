package fieldcov

import (
	"testing"

	policy "github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/internal/core/predicate"
)

func TestBugHunt_Analyze_ControlResultsDeterminism(t *testing.T) {
	// Controls with the same severity should sort by ControlID as tie-breaker
	controls := []policy.ControlDefinition{
		{
			ID:       "CTL.Z.001",
			Severity: policy.SeverityHigh,
			UnsafePredicate: policy.UnsafePredicate{
				All: []policy.PredicateRule{
					{Field: predicate.NewFieldPath("properties.storage.field"), Op: predicate.OpEq},
				},
			},
		},
		{
			ID:       "CTL.A.001",
			Severity: policy.SeverityHigh,
			UnsafePredicate: policy.UnsafePredicate{
				All: []policy.PredicateRule{
					{Field: predicate.NewFieldPath("properties.storage.field"), Op: predicate.OpEq},
				},
			},
		},
	}

	report := Analyze(AnalyzeInput{
		Controls:  controls,
		Snapshots: nil,
	})

	if len(only(report, SilentRisk)) != 2 {
		t.Fatalf("expected 2 silent risk controls, got %d", len(only(report, SilentRisk)))
	}

	// We expect the items to be sorted by ControlID as the tie-breaker: "CTL.A.001" then "CTL.Z.001"
	if only(report, SilentRisk)[0].ControlID != "CTL.A.001" {
		t.Errorf("only(report, SilentRisk)[0] = %s, want CTL.A.001", only(report, SilentRisk)[0].ControlID)
	}
	if only(report, SilentRisk)[1].ControlID != "CTL.Z.001" {
		t.Errorf("only(report, SilentRisk)[1] = %s, want CTL.Z.001", only(report, SilentRisk)[1].ControlID)
	}
}
