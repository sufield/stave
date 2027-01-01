package text

import (
	"strings"
	"testing"
	"time"

	appcontracts "github.com/sufield/stave/internal/core/contracts"
	"github.com/sufield/stave/internal/core/evaluation"
	"github.com/sufield/stave/internal/core/findings"
)

const withinLimitSection = `
Within limit (1 check on 1 asset) — unsafe now, and a violation after the due date
--------------------------------------------------
  CTL.TEST.PUBLIC.001                          reports
             Due 2026-01-16T00:00:00Z (first seen unsafe 2026-01-09T00:00:00Z, limit 7d)
`

func withinLimitReport() evaluation.ComplianceReport {
	since := time.Date(2026, 1, 9, 0, 0, 0, 0, time.UTC)
	return evaluation.ComplianceReport{WithinLimit: findings.ThresholdItems{{
		ControlID: "CTL.TEST.PUBLIC.001", AssetID: "arn:aws:s3:::reports",
		FirstUnsafeAt: since, DueAt: since.AddDate(0, 0, 7), Threshold: 7 * 24 * time.Hour,
	}}}
}

func TestWithinLimitIsListed(t *testing.T) {
	for _, verbose := range []bool{false, true} {
		w := &FindingWriter{Verbose: verbose}
		want := withinLimitSection
		if verbose {
			want = strings.Replace(want, " reports", " arn:aws:s3:::reports", 1)
		}

		data, err := w.MarshalFindings(&appcontracts.EnrichedResult{Result: withinLimitReport()})
		if err != nil {
			t.Fatal(err)
		}
		out := string(data)
		if !strings.Contains(out, want) {
			t.Errorf("verbose %v, no findings: got:\n%s\nwant:%s", verbose, out, want)
		}
		if strings.Contains(out, "No violations found.") || !strings.Contains(out, "No violations yet: 1 check found an unsafe asset that is still inside its time limit.") {
			t.Errorf("verbose %v: the first line hides the unsafe asset:\n%s", verbose, out)
		}

		withFinding := withinLimitReport()
		withFinding.Findings = []evaluation.Finding{{ControlID: "CTL.TEST.LOG.001", AssetID: "b"}}
		data, err = w.MarshalFindings(&appcontracts.EnrichedResult{Result: withFinding})
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(data), want) {
			t.Errorf("verbose %v, with a finding: got:\n%s\nwant:%s", verbose, data, want)
		}
	}
}
