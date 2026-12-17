package evidence

import (
	"strings"
	"testing"

	"github.com/sufield/stave/internal/core/evaluation"
	"github.com/sufield/stave/internal/core/report"
)

func TestBuildSummary_DataGaps(t *testing.T) {
	gaps := buildSummary(BundleInput{Assessment: &report.Assessment{
		Status:  evaluation.StateCompliant,
		Summary: evaluation.ComplianceSummary{TotalAssets: 1, Indeterminate: 2, Unevaluated: 1},
	}})
	for _, want := range []string{"Indeterminate:     2", "Not evaluated:     1", "Data gaps:"} {
		if !strings.Contains(string(gaps), want) {
			t.Errorf("summary missing %q:\n%s", want, gaps)
		}
	}

	clean := buildSummary(BundleInput{Assessment: &report.Assessment{
		Status:  evaluation.StateCompliant,
		Summary: evaluation.ComplianceSummary{TotalAssets: 1},
	}})
	if strings.Contains(string(clean), "Data gaps") {
		t.Errorf("clean summary mentions data gaps:\n%s", clean)
	}
}
