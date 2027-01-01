package validator

import (
	"testing"
	"time"

	"github.com/sufield/stave/internal/core/report"
)

func TestValidateComparison_PassesSchemaValidation(t *testing.T) {
	v := report.NewComparison(report.ComparisonRequest{
		Run: report.ComparisonRunInfo{
			ToolVersion:     "0.1.0",
			Offline:         true,
			EvalTime:        time.Now(),
			SLAThreshold:    24 * time.Hour,
			BeforeSnapshots: 1,
			AfterSnapshots:  1,
		},
		Summary: report.ComparisonSummary{
			PreviousViolations: 1,
			CurrentViolations:  0,
			Remediated:         1,
			Open:               0,
			Regressions:        0,
		},
	})

	if err := ValidateComparison(v); err != nil {
		t.Fatalf("ValidateComparison failed: %v", err)
	}
}
