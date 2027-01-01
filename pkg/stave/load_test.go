package stave_test

import (
	"context"
	"errors"
	"testing"

	"github.com/sufield/stave/pkg/stave"
)

// A saved `stave apply` run loads and diffs against itself with no change.
func TestLoadAssessmentRoundTripsThroughDiff(t *testing.T) {
	a, err := stave.LoadAssessment(context.Background(), "../../testdata/e2e/e2e-21-identity-violations/expected.out.json")
	if err != nil {
		t.Fatalf("LoadAssessment: %v", err)
	}
	if len(a.Findings) == 0 || a.Run.EvalTime.IsZero() {
		t.Fatalf("loaded assessment is empty: %d findings, eval time %v", len(a.Findings), a.Run.EvalTime)
	}
	d := stave.DiffAssessments(a, a)
	if len(d.Added) != 0 || len(d.Removed) != 0 || len(d.Unchanged) != len(a.Findings) {
		t.Fatalf("self-diff: added %d removed %d unchanged %d of %d", len(d.Added), len(d.Removed), len(d.Unchanged), len(a.Findings))
	}

	if _, err := stave.LoadAssessment(context.Background(), "testdata/does-not-exist.json"); err == nil {
		t.Fatal("LoadAssessment accepted a missing file")
	}
}

// A loaded finding keeps the remediation saved in the run, not a
// class default.
func TestLoadAssessmentKeepsSavedRemediation(t *testing.T) {
	a, err := stave.LoadAssessment(context.Background(), "../../testdata/e2e/e2e-disclosure-cloudtrail-log-validation-off/expected.out.json")
	if err != nil {
		t.Fatalf("LoadAssessment: %v", err)
	}
	got := a.Findings[0].Remediation
	if got.Description != "CloudTrail log file validation is not enabled." ||
		got.Action != "aws cloudtrail update-trail --name <trail-name> --enable-log-file-validation" {
		t.Fatalf("Remediation = %+v, want the saved control remediation", got)
	}
}

// A comparison with a file that leaves results out would show them as removed.
func TestLoadAssessmentRefusesAFilteredReport(t *testing.T) {
	const chainsOnly = "../../testdata/e2e/e2e-h1-shopify-98819/expected.out.json"
	if _, err := stave.LoadAssessment(context.Background(), chainsOnly); !errors.Is(err, stave.ErrInvalidInput) {
		t.Errorf("got %v, want ErrInvalidInput", err)
	}
}
