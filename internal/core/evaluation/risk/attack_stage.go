package risk

import (
	"cmp"
	"fmt"
	"slices"

	policy "github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/internal/core/kernel"
)

// allAttackStages lists the MITRE ATT&CK-aligned stages that Stave recognizes.
// Access via AttackStages() so the slice cannot be mutated by callers.
var allAttackStages = []kernel.AttackStage{
	kernel.AttackStageInitialAccess,
	kernel.AttackStageExecution,
	kernel.AttackStageCredentialAccess,
	kernel.AttackStagePersistence,
	kernel.AttackStagePrivilegeEscalation,
	kernel.AttackStageLateralMovement,
	kernel.AttackStageDiscovery,
	kernel.AttackStageCollection,
	kernel.AttackStageExfiltration,
	kernel.AttackStageDetectionEvasion,
	kernel.AttackStageImpact,
	kernel.AttackStageResilience,
}

// AttackStages returns a defensive copy of the recognised attack
// stages. Callers that need a stable list use this instead of touching
// the (now unexported) backing slice directly so a misbehaving
// consumer cannot mutate the catalog.
func AttackStages() []kernel.AttackStage {
	out := make([]kernel.AttackStage, len(allAttackStages))
	copy(out, allAttackStages)
	return out
}

// BuildAttackStageSummary gives each attack stage the first that applies:
//   - its worst severity, if a check is a violation
//   - UNDECIDED, if data is missing for a check
//   - WITHIN LIMIT, if an asset is unsafe but still inside its time limit
//   - PASS, if a check passed
//   - NOT CHECKED
//
// The number of undecided and of within-limit checks is next to it.
// A control/asset pair must be in one list only. lookup gives the stage and
// severity of each control. Markers don't count: they only record facts.
func BuildAttackStageSummary(
	violations, undecided, withinLimit, passed []FailingControl,
	lookup map[kernel.ControlID]*policy.ControlDefinition,
) map[kernel.AttackStage]string {
	stageOf := func(id kernel.ControlID) kernel.AttackStage {
		if ctl := lookup[id]; ctl != nil && !ctl.IsMarker() {
			return ctl.AttackStage()
		}
		return ""
	}
	// A stage is in worst also if its violations have no severity.
	worst := make(map[kernel.AttackStage]policy.Severity)
	for i := range violations {
		if stage := stageOf(violations[i].ControlID); stage != "" {
			worst[stage] = max(worst[stage], lookup[violations[i].ControlID].Severity)
		}
	}
	count := func(checks []FailingControl) map[kernel.AttackStage]int {
		n := make(map[kernel.AttackStage]int)
		for i := range checks {
			n[stageOf(checks[i].ControlID)]++
		}
		return n
	}
	undecidedCount, withinCount, passCount := count(undecided), count(withinLimit), count(passed)

	summary := make(map[kernel.AttackStage]string, len(allAttackStages))
	for _, stage := range allAttackStages {
		severity, violated := worst[stage]
		n, within := undecidedCount[stage], withinCount[stage]
		switch {
		case violated && n > 0 && within > 0:
			summary[stage] = fmt.Sprintf("%s (%d undecided, %d within limit)", severityLabel(severity), n, within)
		case violated && n > 0:
			summary[stage] = fmt.Sprintf("%s (%d undecided)", severityLabel(severity), n)
		case violated && within > 0:
			summary[stage] = fmt.Sprintf("%s (%d within limit)", severityLabel(severity), within)
		case violated:
			summary[stage] = severityLabel(severity)
		case n > 0 && within > 0:
			summary[stage] = fmt.Sprintf("UNDECIDED (%d), %d within limit", n, within)
		case n > 0:
			summary[stage] = fmt.Sprintf("UNDECIDED (%d)", n)
		case within > 0:
			summary[stage] = fmt.Sprintf("WITHIN LIMIT (%d)", within)
		case passCount[stage] > 0:
			summary[stage] = "PASS"
		default:
			summary[stage] = "NOT CHECKED"
		}
	}
	return summary
}

// killChainOrder defines the MITRE ATT&CK-aligned kill chain
// ordering. Lower index = earlier in the chain. Unrecognized stages
// sort after all known stages.
var killChainOrder = map[kernel.AttackStage]int{
	kernel.AttackStageInitialAccess:       0,
	kernel.AttackStageExecution:           1,
	kernel.AttackStageCredentialAccess:    2,
	kernel.AttackStagePersistence:         3,
	kernel.AttackStagePrivilegeEscalation: 4,
	kernel.AttackStageDiscovery:           5,
	kernel.AttackStageLateralMovement:     6,
	kernel.AttackStageCollection:          7,
	kernel.AttackStageExfiltration:        8,
	kernel.AttackStageDetectionEvasion:    9,
	kernel.AttackStageImpact:              10,
	kernel.AttackStageResilience:          11,
}

// SortStagesByKillChain returns a copy of stages sorted by kill chain
// order (earliest stage first).
func SortStagesByKillChain(stages []kernel.AttackStage) []kernel.AttackStage {
	out := slices.Clone(stages)
	slices.SortFunc(out, func(a, b kernel.AttackStage) int {
		oa, oka := killChainOrder[a]
		ob, okb := killChainOrder[b]
		if !oka {
			oa = 999
		}
		if !okb {
			ob = 999
		}
		return cmp.Compare(oa, ob)
	})
	return out
}

// severityLabel is the label of a violation, so it is never PASS.
func severityLabel(s policy.Severity) string {
	switch s {
	case policy.SeverityCritical:
		return "CRITICAL"
	case policy.SeverityHigh:
		return "HIGH"
	case policy.SeverityMedium:
		return "MEDIUM"
	case policy.SeverityLow:
		return "LOW"
	default:
		return "INFO"
	}
}
