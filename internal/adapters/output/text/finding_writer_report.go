package text

import (
	"fmt"
	"strings"

	"github.com/sufield/stave/internal/core/evaluation"
	"github.com/sufield/stave/internal/core/kernel"
)

func (w *FindingWriter) writeChainFindings(d *drawer, result *evaluation.ComplianceReport) {
	if !result.HasChainFindings() {
		return
	}
	d.f("\nCompound Risk Chains")
	d.f("\n--------------------\n")
	for i := range result.ChainFindings {
		cf := &result.ChainFindings[i]
		d.f("\n  [%s] Chain: %s\n", cf.SeverityLabel(), cf.ChainID)
		if cf.HasDescription() {
			d.f("  %s\n", strings.TrimSpace(cf.Description))
		}
		d.f("  Failing:    %s\n", strings.Join(controlIDStrings(cf.ControlsFailing), ", "))
		fix := "any"
		if n := cf.FixesNeeded(); n > 1 {
			fix = fmt.Sprintf("at least %d", n)
		}
		d.f("  Fix %s of: %s\n", fix, strings.Join(controlIDStrings(cf.ControlsFailing), ", "))
		if cf.HasAttackStages() {
			d.f("  Stages:     %s\n", strings.Join(attackStageStrings(cf.AttackStages), ", "))
		}
	}
}

func (w *FindingWriter) writeAttackStageSummary(d *drawer, result *evaluation.ComplianceReport) {
	if !result.HasAttackStageSummary() {
		return
	}
	d.f("\nAttack Stage Summary")
	d.f("\n--------------------\n")
	for _, stage := range []kernel.AttackStage{
		kernel.AttackStageInitialAccess, kernel.AttackStageExecution,
		kernel.AttackStageCredentialAccess, kernel.AttackStagePersistence,
		kernel.AttackStageCollection, kernel.AttackStageExfiltration,
		kernel.AttackStageDetectionEvasion, kernel.AttackStageResilience,
	} {
		status, ok := result.AttackStageSummary[stage]
		if !ok {
			continue
		}
		d.f("  %-20s %s\n", stage, status)
	}
}

func controlIDStrings(ids []kernel.ControlID) []string {
	s := make([]string, len(ids))
	for i, id := range ids {
		s[i] = string(id)
	}
	return s
}

func attackStageStrings(stages []kernel.AttackStage) []string {
	s := make([]string, len(stages))
	for i, st := range stages {
		s[i] = string(st)
	}
	return s
}
