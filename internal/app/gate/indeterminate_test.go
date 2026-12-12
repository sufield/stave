package gate

import (
	"context"
	"errors"
	"testing"
)

type mockIndeterminateCounter struct {
	count int
	err   error
}

func (m *mockIndeterminateCounter) CountIndeterminate(_ context.Context, _ string) (int, error) {
	return m.count, m.err
}

// An evaluation with no findings but indeterminate results must not pass:
// missing data is not a pass (stave apply exits 5 for it).
func TestEvaluate_IndeterminateBlocks(t *testing.T) {
	cases := []struct {
		name          string
		policy        Policy
		findings      int
		newFindings   int
		indeterminate int
		wantPass      bool
		wantInd       int
	}{
		{"any: clean", PolicyAny, 0, 0, 0, true, 0},
		{"any: indeterminate only", PolicyAny, 0, 0, 7, false, 7},
		{"any: findings win over indeterminate", PolicyAny, 2, 0, 7, false, 0},
		{"new: clean", PolicyNew, 3, 0, 0, true, 0},
		{"new: indeterminate only", PolicyNew, 3, 0, 4, false, 4},
		{"new: new findings win", PolicyNew, 3, 1, 4, false, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			deps := EvaluateDeps{
				FindingsCounter:      &mockFindingsCounter{count: tc.findings},
				BaselineComparer:     &mockBaselineComparer{current: tc.findings, new: tc.newFindings},
				IndeterminateCounter: &mockIndeterminateCounter{count: tc.indeterminate},
			}
			resp, err := Evaluate(context.Background(), EvaluateRequest{Policy: tc.policy}, deps)
			if err != nil {
				t.Fatalf("Evaluate: %v", err)
			}
			if resp.Passed != tc.wantPass || resp.Indeterminate != tc.wantInd {
				t.Fatalf("Passed=%v Indeterminate=%d, want %v %d (reason %q)",
					resp.Passed, resp.Indeterminate, tc.wantPass, tc.wantInd, resp.Reason)
			}
		})
	}
}

func TestEvaluate_IndeterminateCounterError(t *testing.T) {
	deps := EvaluateDeps{
		FindingsCounter:      &mockFindingsCounter{},
		IndeterminateCounter: &mockIndeterminateCounter{err: errors.New("boom")},
	}
	if _, err := Evaluate(context.Background(), EvaluateRequest{Policy: PolicyAny}, deps); err == nil {
		t.Fatal("expected error when the indeterminate count cannot be read")
	}
}
