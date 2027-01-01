package eval

import (
	"slices"
	"testing"

	policy "github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/internal/core/evaluation"
	"github.com/sufield/stave/internal/core/findings"
	"github.com/sufield/stave/internal/core/kernel"
)

// The verdict of a check isn't enough: a missing field can leave it at
// VIOLATION or at PASS, and only the finding says that the check is undecided.
func TestAttackStageSummaryReadsFindings(t *testing.T) {
	const undecided = "a field is missing"
	stages := map[kernel.ControlID]string{"NOTYET": "collection", "TOOFEW": "execution", "OPEN": "initial_access", "GAP": "exfiltration", "ACCEPTED": "persistence", "CLOSED": "impact", "NODATA": "discovery"}
	var controls []policy.ControlDefinition
	for id, stage := range stages {
		controls = append(controls, policy.ControlDefinition{ID: id, Severity: policy.SeverityHigh, Type: policy.TypeUnsafeState,
			Params: policy.NewParams(map[string]any{"attack_stage": stage})})
	}
	report := &evaluation.ComplianceReport{
		Findings: []evaluation.Finding{
			{ControlID: "OPEN", AssetID: "b"},
			{ControlID: "ACCEPTED", AssetID: "b", InconclusiveReason: undecided, Status: evaluation.FindingSuppressed},
		},
		IndeterminateFindings: []evaluation.Finding{
			{ControlID: "GAP", AssetID: "b", InconclusiveReason: undecided},
			{ControlID: "TOOFEW", AssetID: "b", InconclusiveReason: undecided},
		},
		// A risk signal is an asset that is unsafe now, with or without a finding.
		RiskSignals: findings.ThresholdItems{{ControlID: "OPEN", AssetID: "b"}, {ControlID: "NOTYET", AssetID: "b"}, {ControlID: "TOOFEW", AssetID: "b"}},
		Checks: []evaluation.ResourceCheck{
			{ControlID: "OPEN", AssetID: "b", Verdict: evaluation.VerdictViolation},
			{ControlID: "NOTYET", AssetID: "b", Verdict: evaluation.VerdictPass},
			{ControlID: "TOOFEW", AssetID: "b", Verdict: evaluation.VerdictInconclusive},
			{ControlID: "GAP", AssetID: "b", Verdict: evaluation.VerdictViolation},
			{ControlID: "ACCEPTED", AssetID: "b", Verdict: evaluation.VerdictPass},
			{ControlID: "CLOSED", AssetID: "b", Verdict: evaluation.VerdictPass},
			{ControlID: "NODATA", AssetID: "b", Verdict: evaluation.VerdictNotApplicable},
		},
	}
	(&AuditWorkflow{}).enrichWithRiskReasoning(report, controls, nil, nil, nil)
	for stage, want := range map[kernel.AttackStage]string{
		"initial_access": "HIGH", "collection": "WITHIN LIMIT (1)", "execution": "UNDECIDED (1)", "exfiltration": "UNDECIDED (1)", "persistence": "UNDECIDED (1)", "impact": "PASS", "discovery": "NOT CHECKED",
	} {
		if got := report.AttackStageSummary[stage]; got != want {
			t.Errorf("%s = %q, want %q", stage, got, want)
		}
	}
	var within []kernel.ControlID
	for i := range report.WithinLimit {
		within = append(within, report.WithinLimit[i].ControlID)
	}
	if want := []kernel.ControlID{"NOTYET", "TOOFEW"}; !slices.Equal(within, want) {
		t.Errorf("within limit: %v, want %v", within, want)
	}
}

// A control that passes only because its time limit isn't over is no safeguard
// that holds: the asset is unsafe now.
func TestNearMissStateOfAControlWithinItsLimit(t *testing.T) {
	const undecided = "a field is missing"
	var controls []policy.ControlDefinition
	var chains []policy.ChainDefinition
	var checks []evaluation.ResourceCheck
	want := map[kernel.ControlID]findings.MissingControlState{
		"NOTYET": findings.MissingControlWithinLimit, "CLOSED": findings.MissingControlHolding, "GAP": findings.MissingControlUndecided,
	}
	for _, id := range []kernel.ControlID{"OPEN", "NOTYET", "CLOSED", "GAP"} {
		controls = append(controls, policy.ControlDefinition{ID: id, Severity: policy.SeverityHigh, Type: policy.TypeUnsafeState})
		verdict := evaluation.VerdictPass
		if id == "OPEN" {
			verdict = evaluation.VerdictViolation
		} else {
			chains = append(chains, policy.ChainDefinition{ID: kernel.ChainID(id), ControlIDs: []kernel.ControlID{"OPEN", id}, EscalationThreshold: 2, CompoundSeverity: policy.SeverityHigh})
		}
		checks = append(checks, evaluation.ResourceCheck{ControlID: id, AssetID: "b", Verdict: verdict})
	}
	report := &evaluation.ComplianceReport{
		Findings:              []evaluation.Finding{{ControlID: "OPEN", AssetID: "b"}},
		IndeterminateFindings: []evaluation.Finding{{ControlID: "GAP", AssetID: "b", InconclusiveReason: undecided}},
		// GAP is both: missing data comes first, as in the stage summary.
		RiskSignals: findings.ThresholdItems{{ControlID: "OPEN", AssetID: "b"}, {ControlID: "NOTYET", AssetID: "b"}, {ControlID: "GAP", AssetID: "b"}},
		Checks:      checks,
	}
	(&AuditWorkflow{}).enrichWithRiskReasoning(report, controls, chains, nil, nil)
	if len(report.NearMissChains) != len(want) {
		t.Fatalf("%d near misses, want %d", len(report.NearMissChains), len(want))
	}
	for _, nm := range report.NearMissChains {
		if nm.MissingControlState != want[nm.MissingControl] {
			t.Errorf("%s = %q, want %q", nm.MissingControl, nm.MissingControlState, want[nm.MissingControl])
		}
	}
	// The finding's own near misses say the same.
	for _, nm := range report.Findings[0].NearMissChains {
		if nm.MissingControlState != want[nm.MissingControl] {
			t.Errorf("finding: %s = %q, want %q", nm.MissingControl, nm.MissingControlState, want[nm.MissingControl])
		}
	}
}
