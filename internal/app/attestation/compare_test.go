package attestation

import (
	"testing"
	"time"

	"github.com/sufield/stave/internal/core/asset"
	"github.com/sufield/stave/internal/core/evaluation"
	"github.com/sufield/stave/internal/core/kernel"
)

func reportWith(fs []evaluation.Finding) *evaluation.ComplianceReport {
	return &evaluation.ComplianceReport{Findings: fs}
}

// passing is a report in which control passes on the asset.
func passing(control kernel.ControlID, id asset.ID) *evaluation.ComplianceReport {
	return &evaluation.ComplianceReport{Checks: []evaluation.ResourceCheck{{ControlID: control, AssetID: id, Verdict: evaluation.VerdictPass}}}
}

func TestCompare_NoFindings(t *testing.T) {
	result, err := Compare(CompareRequest{
		Baseline:     reportWith(nil),
		Target:       reportWith(nil),
		EvalTime:     time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC),
		SLAThreshold: 24 * time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.Attestation.Summary.Open != 0 {
		t.Fatalf("open = %d", result.Attestation.Summary.Open)
	}
	if result.Attestation.Summary.Regressions != 0 {
		t.Fatalf("regressions = %d", result.Attestation.Summary.Regressions)
	}
}

func TestCompare_AllRemediated(t *testing.T) {
	before := []evaluation.Finding{
		{ControlID: kernel.ControlID("CTL.TEST.001"), AssetID: asset.ID("bucket-a")},
	}
	result, err := Compare(CompareRequest{
		Baseline:          reportWith(before),
		Target:            passing("CTL.TEST.001", "bucket-a"),
		BaselineSnapshots: 2,
		TargetSnapshots:   2,
		EvalTime:          time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC),
		SLAThreshold:      24 * time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.Attestation.Summary.Open != 0 {
		t.Fatalf("open = %d", result.Attestation.Summary.Open)
	}
	if result.Attestation.Summary.Regressions != 0 {
		t.Fatalf("regressions = %d", result.Attestation.Summary.Regressions)
	}
	if result.Attestation.Summary.Remediated != 1 {
		t.Fatalf("remediated = %d, want 1", result.Attestation.Summary.Remediated)
	}
}

func TestCompare_WithOpen(t *testing.T) {
	finding := evaluation.Finding{
		ControlID: kernel.ControlID("CTL.TEST.001"),
		AssetID:   asset.ID("bucket-a"),
	}
	result, err := Compare(CompareRequest{
		Baseline:          reportWith([]evaluation.Finding{finding}),
		Target:            reportWith([]evaluation.Finding{finding}),
		BaselineSnapshots: 2,
		TargetSnapshots:   2,
		EvalTime:          time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC),
		SLAThreshold:      24 * time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.Attestation.Summary.Open != 1 {
		t.Fatalf("open = %d, want 1", result.Attestation.Summary.Open)
	}
}

func TestCompare_WithRegressions(t *testing.T) {
	result, err := Compare(CompareRequest{
		Baseline: reportWith(nil),
		Target: reportWith([]evaluation.Finding{
			{ControlID: kernel.ControlID("CTL.NEW.001"), AssetID: asset.ID("bucket-new")},
		}),
		BaselineSnapshots: 2,
		TargetSnapshots:   2,
		EvalTime:          time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC),
		SLAThreshold:      24 * time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.Attestation.Summary.Regressions != 1 {
		t.Fatalf("regressions = %d, want 1", result.Attestation.Summary.Regressions)
	}
}

func TestCompare_WithSanitizer(t *testing.T) {
	before := []evaluation.Finding{
		{ControlID: kernel.ControlID("CTL.TEST.001"), AssetID: asset.ID("bucket-a")},
	}
	result, err := Compare(CompareRequest{
		Baseline:     reportWith(before),
		Target:       passing("CTL.TEST.001", "bucket-a"),
		EvalTime:     time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC),
		SLAThreshold: 24 * time.Hour,
		Sanitizer:    testSanitizer{},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Attestation.Remediated) != 1 {
		t.Fatalf("expected 1 remediated entry, got %d", len(result.Attestation.Remediated))
	}
	if string(result.Attestation.Remediated[0].AssetID) == "bucket-a" {
		t.Fatal("asset ID should be sanitized")
	}
}

func TestFindingsToEntries_Empty(t *testing.T) {
	entries := findingsToEntries(nil, nil)
	if entries != nil {
		t.Fatal("expected nil for empty findings")
	}
}

func TestFindingsToEntries_NoSanitizer(t *testing.T) {
	findings := []evaluation.Finding{
		{ControlID: kernel.ControlID("CTL.TEST.001"), AssetID: asset.ID("bucket-a"), AssetType: "aws_s3_bucket"},
	}
	entries := findingsToEntries(nil, findings)
	if len(entries) != 1 {
		t.Fatalf("expected 1 entry, got %d", len(entries))
	}
	if string(entries[0].AssetID) != "bucket-a" {
		t.Fatalf("asset ID should not be sanitized: %s", entries[0].AssetID)
	}
}

type testSanitizer struct{}

func (testSanitizer) ID(s string) string    { return "REDACTED-" + s }
func (testSanitizer) Path(s string) string  { return s }
func (testSanitizer) Value(s string) string { return s }
func (testSanitizer) IsName(string) bool    { return false }
