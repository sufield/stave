package text

import (
	"strings"
	"testing"

	appcontracts "github.com/sufield/stave/internal/core/contracts"
	"github.com/sufield/stave/internal/core/evaluation"
	"github.com/sufield/stave/internal/core/evaluation/risk"
	"github.com/sufield/stave/internal/core/kernel"
)

func TestAttackStageSummaryShowsEveryStage(t *testing.T) {
	report := evaluation.ComplianceReport{
		Findings:           []evaluation.Finding{{ControlID: "CTL.TEST.LOG.001", AssetID: "b"}},
		AttackStageSummary: map[kernel.AttackStage]string{},
	}
	for _, stage := range risk.AttackStages() {
		report.AttackStageSummary[stage] = "STATUS-" + string(stage)
	}
	data, err := (&FindingWriter{Verbose: true}).MarshalFindings(&appcontracts.EnrichedResult{Result: report})
	if err != nil {
		t.Fatal(err)
	}
	for _, stage := range risk.AttackStages() {
		if !strings.Contains(string(data), "STATUS-"+string(stage)+"\n") {
			t.Errorf("%s isn't in the summary", stage)
		}
	}
}
