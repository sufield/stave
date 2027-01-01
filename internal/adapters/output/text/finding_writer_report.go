package text

import (
	"maps"
	"slices"
	"strings"

	"github.com/sufield/stave/internal/core/evaluation"
	"github.com/sufield/stave/internal/core/evaluation/risk"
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
		writeUnseenAssets(d, "  ", cf.UnseenAssets)
		d.f("  Failing:    %s\n", strings.Join(controlIDStrings(cf.ControlsFailing), ", "))
		d.f("  Fix %s\n", cf.FixGuidance())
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
	for _, stage := range risk.SortStagesByKillChain(slices.Collect(maps.Keys(result.AttackStageSummary))) {
		d.f("  %-20s %s\n", stage, result.AttackStageSummary[stage])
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
