package trace

import "testing"

func TestComputeSummary_Empty(t *testing.T) {
	s := ComputeSummary(nil)
	if s.TotalAssessments != 0 {
		t.Errorf("total = %d, want 0", s.TotalAssessments)
	}
}

func TestComputeSummary_AllVerdicts(t *testing.T) {
	assessments := []Assessment{
		{Verdict: "VIOLATION"},
		{Verdict: "VIOLATION"},
		{Verdict: "PASS"},
		{Verdict: "PASS"},
		{Verdict: "PASS"},
		{Verdict: "SKIPPED"},
		{Verdict: "INCONCLUSIVE"},
		{Verdict: "NOT_APPLICABLE"},
		{Verdict: "MARKER"},
		{Verdict: "WITHIN_LIMIT"},
	}
	s := ComputeSummary(assessments)
	if s.WithinLimit != 1 {
		t.Errorf("within_limit = %d, want 1", s.WithinLimit)
	}
	if s.TotalAssessments != 10 {
		t.Errorf("total = %d, want 10", s.TotalAssessments)
	}
	if s.Violations != 2 {
		t.Errorf("violations = %d, want 2", s.Violations)
	}
	if s.Passes != 3 {
		t.Errorf("passes = %d, want 3", s.Passes)
	}
	if s.Markers != 1 {
		t.Errorf("markers = %d, want 1", s.Markers)
	}
	if s.Skipped != 1 {
		t.Errorf("skipped = %d, want 1", s.Skipped)
	}
	if s.NotApplicable != 1 {
		t.Errorf("not_applicable = %d, want 1", s.NotApplicable)
	}
	if s.Inconclusive != 1 {
		t.Errorf("inconclusive = %d, want 1", s.Inconclusive)
	}
}

func TestComputeSummary_UnknownVerdict(t *testing.T) {
	assessments := []Assessment{
		{Verdict: "UNKNOWN_THING"},
		{Verdict: "PASS"},
	}
	s := ComputeSummary(assessments)
	if s.TotalAssessments != 2 {
		t.Errorf("total = %d, want 2", s.TotalAssessments)
	}
	if s.Passes != 1 {
		t.Errorf("passes = %d, want 1", s.Passes)
	}
	if s.Violations+s.Skipped+s.Inconclusive != 0 {
		t.Errorf("unknown verdict should not increment any counter")
	}
}
