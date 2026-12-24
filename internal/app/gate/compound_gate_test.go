package gate

import (
	"context"
	"testing"

	"github.com/sufield/stave/internal/core/evaluation/remediation"
	"github.com/sufield/stave/internal/core/findings"
	"github.com/sufield/stave/internal/core/report"
)

// fail_on_any_violation must see compound findings and the summary count,
// not only the listed single-control findings: stave apply without
// --include-atomic lists no single-control findings when chains fire.
func TestEvaluateAny_CompoundFindingsFail(t *testing.T) {
	cases := []struct {
		name                              string
		findings, compound, indeterminate int
		wantExit                          int
	}{
		{"clean", 0, 0, 0, 0},
		{"atomic only", 1, 0, 0, 3},
		{"compound only", 0, 1, 0, 3},
		{"compound + indeterminate", 0, 1, 5, 3},
		{"indeterminate only", 0, 0, 5, 5},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := &report.Assessment{
				Findings:              make([]remediation.Finding, tc.findings),
				IndeterminateFindings: make([]remediation.Finding, tc.indeterminate),
				ChainFindings:         make([]findings.CompoundFinding, tc.compound),
			}
			counter, err := NewFindingsCounter(func(context.Context, string) (*report.Assessment, error) { return a, nil })
			if err != nil {
				t.Fatal(err)
			}
			resp, err := Evaluate(context.Background(), EvaluateRequest{Policy: PolicyAny, EvaluationPath: "e.json"},
				EvaluateDeps{FindingsCounter: counter, IndeterminateCounter: counter})
			if err != nil {
				t.Fatalf("Evaluate: %v", err)
			}
			exit := 0
			switch {
			case resp.Passed:
			case resp.Indeterminate > 0:
				exit = 5
			default:
				exit = 3
			}
			if exit != tc.wantExit {
				t.Fatalf("exit %d, want %d (reason %q)", exit, tc.wantExit, resp.Reason)
			}
		})
	}
}

func TestHidesAtomicFindings(t *testing.T) {
	if (&report.Assessment{}).HidesAtomicFindings() {
		t.Error("complete file: HidesAtomicFindings = true")
	}
	if !(&report.Assessment{AtomicFindingsOmitted: true}).HidesAtomicFindings() {
		t.Error("compound-only file: HidesAtomicFindings = false")
	}
}
