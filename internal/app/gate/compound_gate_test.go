package gate

import (
	"context"
	"testing"

	"github.com/sufield/stave/internal/core/evaluation"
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

// A file is refused when it says that a filter flag left results out, or when its
// status needs a result that isn't there.
func TestRequireUnfiltered(t *testing.T) {
	one := make([]remediation.Finding, 1)
	chain := make([]findings.CompoundFinding, 1)
	unseen := make([]evaluation.UnevaluatedAsset, 1)
	const violated, undecided = evaluation.StateNonCompliant, evaluation.StateInconclusive
	for name, tc := range map[string]struct {
		a       report.Assessment
		refused bool
	}{
		"clean":                         {report.Assessment{Status: evaluation.StateCompliant}, false},
		"finding":                       {report.Assessment{Status: violated, Findings: one}, false},
		"chain of markers":              {report.Assessment{Status: violated, ChainFindings: chain, MarkerFindings: one}, false},
		"chains only":                   {report.Assessment{Status: violated, ChainFindings: chain, AtomicFindingsOmitted: true, ViolationsOmitted: 2}, false},
		"undecided":                     {report.Assessment{Status: undecided, IndeterminateFindings: one}, false},
		"unevaluated asset":             {report.Assessment{Status: undecided, UnevaluatedAssets: unseen}, false},
		"violations left out, counted":  {report.Assessment{Status: violated, ViolationsOmitted: 1}, true},
		"undecided left out, counted":   {report.Assessment{Status: undecided, IndeterminateOmitted: 1}, true},
		"violations left out":           {report.Assessment{Status: violated, IndeterminateFindings: one}, true},
		"violations left out, chain":    {report.Assessment{Status: violated, ChainFindings: chain}, true},
		"undecided left out":            {report.Assessment{Status: undecided}, true},
		"undecided left out, violation": {report.Assessment{Status: violated, Findings: one}, false}, // can't be recognized
	} {
		if err := tc.a.RequireUnfiltered(); (err != nil) != tc.refused {
			t.Errorf("%s: refused = %v, want %v", name, err, tc.refused)
		}
	}
}
