package risk

import (
	"testing"

	"github.com/sufield/stave/internal/core/asset"
	policy "github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/internal/core/kernel"
)

func TestBuildAttackStageSummary(t *testing.T) {
	control := func(sev policy.Severity, typ policy.ControlType, stage string) *policy.ControlDefinition {
		return &policy.ControlDefinition{Severity: sev, Type: typ, Params: policy.NewParams(map[string]any{"attack_stage": stage})}
	}
	lookup := map[kernel.ControlID]*policy.ControlDefinition{
		"PUBLIC":     control(policy.SeverityCritical, policy.TypeUnsafeState, "initial_access"),
		"LISTED":     control(policy.SeverityLow, policy.TypeUnsafeState, "initial_access"),
		"ENCRYPT":    control(policy.SeverityHigh, policy.TypeUnsafeState, "exfiltration"),
		"TRAIL":      control(policy.SeverityMedium, policy.TypeUnsafeState, "detection_evasion"),
		"KEYS":       control(policy.SeverityHigh, policy.TypeUnsafeState, "credential_access"),
		"BACKUP":     control(policy.SeverityHigh, policy.TypeUnsafeState, "resilience"),
		"SHARED":     control(policy.SeverityHigh, policy.TypeUnsafeDuration, "collection"),
		"NOSEVERITY": control(policy.SeverityNone, policy.TypeUnsafeState, "impact"),
		"FACT":       control(policy.SeverityInfo, policy.TypeMarker, "discovery"),
		"NOSTAGE":    {Severity: policy.SeverityLow},
	}
	on := func(asset asset.ID, ids ...kernel.ControlID) (out []FailingControl) {
		for _, id := range ids {
			out = append(out, FailingControl{ControlID: id, AssetID: asset})
		}
		return out
	}

	violations := on("b1", "LISTED", "PUBLIC", "ENCRYPT", "NOSEVERITY", "NOSTAGE", "UNKNOWN")
	undecided := append(on("b1", "TRAIL"), on("b2", "PUBLIC", "LISTED", "KEYS", "FACT")...)
	withinLimit := append(on("b3", "SHARED", "LISTED", "KEYS"), on("b4", "SHARED")...)
	passed := append(on("b1", "KEYS", "BACKUP", "FACT"), on("b2", "ENCRYPT", "SHARED")...)
	got := BuildAttackStageSummary(violations, undecided, withinLimit, passed, lookup)

	want := map[kernel.AttackStage]string{
		"initial_access":    "CRITICAL (2 undecided, 1 within limit)",
		"exfiltration":      "HIGH", // a pass on another asset changes nothing
		"impact":            "INFO", // a violation without a severity is still no pass
		"detection_evasion": "UNDECIDED (1)",
		"credential_access": "UNDECIDED (1), 1 within limit", // and one pass
		"collection":        "WITHIN LIMIT (2)",              // unsafe, so the pass on b2 changes nothing
		"resilience":        "PASS",
		"discovery":         "NOT CHECKED", // a marker only records a fact
	}
	for _, stage := range AttackStages() {
		if want[stage] == "" {
			want[stage] = "NOT CHECKED"
		}
		if got[stage] != want[stage] {
			t.Errorf("%s = %q, want %q", stage, got[stage], want[stage])
		}
	}
}

func TestSortStagesByKillChain(t *testing.T) {
	t.Run("sorts by kill chain order", func(t *testing.T) {
		input := []kernel.AttackStage{"exfiltration", "initial_access", "persistence"}
		got := SortStagesByKillChain(input)
		want := []kernel.AttackStage{"initial_access", "persistence", "exfiltration"}
		if len(got) != 3 || got[0] != want[0] || got[1] != want[1] || got[2] != want[2] {
			t.Errorf("got %v, want %v", got, want)
		}
	})

	t.Run("does not mutate input", func(t *testing.T) {
		input := []kernel.AttackStage{"exfiltration", "initial_access"}
		SortStagesByKillChain(input)
		if input[0] != "exfiltration" {
			t.Error("input was mutated")
		}
	})

	t.Run("empty input", func(t *testing.T) {
		got := SortStagesByKillChain(nil)
		if len(got) != 0 {
			t.Errorf("expected empty, got %v", got)
		}
	})

	t.Run("unknown stages sort last", func(t *testing.T) {
		input := []kernel.AttackStage{"unknown_stage", "initial_access"}
		got := SortStagesByKillChain(input)
		if got[0] != "initial_access" || got[1] != "unknown_stage" {
			t.Errorf("got %v, want [initial_access, unknown_stage]", got)
		}
	})
}
