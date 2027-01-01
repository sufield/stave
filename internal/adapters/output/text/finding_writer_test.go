package text

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/sufield/stave/internal/core/kernel"

	"github.com/sufield/stave/internal/core/asset"

	appeval "github.com/sufield/stave/internal/app/eval"
	"github.com/sufield/stave/internal/core/evaluation"
	"github.com/sufield/stave/internal/core/evaluation/remediation"
	"github.com/sufield/stave/internal/sanitize"
)

func TestFindingWriter_NoViolations(t *testing.T) {
	w := &FindingWriter{Verbose: true}
	enricher := remediation.NewPlanner()
	result := evaluation.ComplianceReport{
		Run: evaluation.RunInfo{
			StaveVersion:      "test",
			Offline:           true,
			EvalTime:          time.Date(2026, 2, 1, 12, 0, 0, 0, time.UTC),
			MaxUnsafeDuration: kernel.Duration(24 * time.Hour),
			EvaluatedState:    "deployed",
		},
	}

	enriched, err := appeval.Enrich(enricher, nil, &result)
	if err != nil {
		t.Fatal(err)
	}
	data, err := w.MarshalFindings(&enriched)
	if err != nil {
		t.Fatalf("MarshalFindings() error = %v", err)
	}

	var buf bytes.Buffer
	buf.Write(data)

	out := buf.String()
	if !strings.Contains(out, "No violations found.") {
		t.Fatalf("expected no-violations message, got:\n%s", out)
	}
	if !strings.Contains(out, "run `stave apply`") {
		t.Fatalf("expected apply next-step hint, got:\n%s", out)
	}
}

func TestFindingWriter_ViolationsWithSections(t *testing.T) {
	w := &FindingWriter{Verbose: true}
	enricher := remediation.NewPlanner()
	sanitizer := sanitize.New(sanitize.WithIDSanitization(true))
	now := time.Date(2026, 2, 1, 12, 0, 0, 0, time.UTC)
	result := evaluation.ComplianceReport{
		Run: evaluation.RunInfo{
			StaveVersion:      "test",
			Offline:           true,
			EvalTime:          now,
			MaxUnsafeDuration: kernel.Duration(24 * time.Hour),
			EvaluatedState:    "deployed",
		},
		Findings: []evaluation.Finding{
			{
				ControlID:          "CTL.S3.PUBLIC.001",
				ControlName:        "No Public Bucket Access",
				ControlDescription: "Bucket must not be public",
				AssetID:            "res-secret",
				AssetType:          kernel.AssetType("storage_bucket"),
				AssetVendor:        kernel.Vendor("aws"),
				Source:             &asset.SourceRef{File: "/tmp/infra/main.tf", Line: 42},
				Evidence: evaluation.Evidence{
					FirstUnsafeAt:       now.Add(-48 * time.Hour),
					LastSeenUnsafeAt:    now.Add(-1 * time.Hour),
					UnsafeDurationHours: 47,
					ThresholdHours:      24,
					ExposureWindowCount: 3,
					WindowDays:          30,
					RecurrenceThreshold: 2,
					TemporalRisk:        "Threshold exceeded",
				},
			},
			{
				ControlID:          "CTL.S3.PUBLIC.002",
				ControlName:        "No Public Bucket Listing",
				ControlDescription: "Bucket list must not be public",
				AssetID:            "res-secret",
				AssetType:          kernel.AssetType("storage_bucket"),
				AssetVendor:        kernel.Vendor("aws"),
				Evidence:           evaluation.Evidence{},
			},
		},
		SkippedControls: []evaluation.SkippedControl{
			{ControlID: "CTL.SKIP.001", ControlName: "Skipped", Reason: "missing resource type"},
		},
		ExemptedAssets: []asset.ExemptedAsset{
			{ID: "skip-secret", Pattern: "*", Reason: "scoped out"},
		},
	}

	enriched, err := appeval.Enrich(enricher, sanitizer, &result)
	if err != nil {
		t.Fatal(err)
	}
	data, err := w.MarshalFindings(&enriched)
	if err != nil {
		t.Fatalf("MarshalFindings() error = %v", err)
	}
	out := string(data)

	contains := []string{
		"Evaluation Results",
		"Violations",
		"Remediation Groups",
		"Skipped Controls: 1",
		"Exempted Assets: 1",
	}
	for _, want := range contains {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in output:\n%s", want, out)
		}
	}

	if strings.Contains(out, "res-secret") {
		t.Fatalf("expected resource ID to be sanitized, got:\n%s", out)
	}
	if strings.Contains(out, "skip-secret") {
		t.Fatalf("expected skipped resource ID to be sanitized, got:\n%s", out)
	}
}

func TestFindingWriter_ViolationDomainSummary(t *testing.T) {
	w := &FindingWriter{Verbose: true}
	enricher := remediation.NewPlanner()
	now := time.Date(2026, 2, 1, 12, 0, 0, 0, time.UTC)

	result := evaluation.ComplianceReport{
		Run: evaluation.RunInfo{
			StaveVersion:      "test",
			Offline:           true,
			EvalTime:          now,
			MaxUnsafeDuration: kernel.Duration(24 * time.Hour),
			EvaluatedState:    "deployed",
		},
		Findings: []evaluation.Finding{
			{ControlID: "CTL.S3.PUBLIC.001", AssetID: "res-1", AssetType: "aws_s3_bucket"},
			{ControlID: "CTL.S3.ACCEPTED.001", AssetID: "res-1", AssetType: "aws_s3_bucket",
				Status: evaluation.FindingSuppressed, InconclusiveReason: "a field is missing"},
			{ControlID: "CTL.UNKNOWN.001", AssetID: "res-2"},
		},
		IndeterminateFindings: []evaluation.Finding{
			{ControlID: "CTL.S3.LOG.001", AssetID: "res-1", AssetType: "aws_s3_bucket", InconclusiveReason: "a field is missing"},
			{ControlID: "CTL.IAM.KEY.001", AssetID: "role", AssetType: "aws_iam_role", InconclusiveReason: "a field is missing"},
		},
		// The verdict of a check with a missing field can be a violation, and so
		// can that of a marker, which has no finding.
		Checks: []evaluation.ResourceCheck{
			{ControlID: "CTL.S3.PUBLIC.001", AssetID: "res-1", AssetDomain: "aws_s3", Verdict: evaluation.VerdictViolation},
			{ControlID: "CTL.S3.LOG.001", AssetID: "res-1", AssetDomain: "aws_s3", Verdict: evaluation.VerdictViolation},
			{ControlID: "CTL.S3.TAG.001", AssetID: "res-1", AssetDomain: "aws_s3", Verdict: evaluation.VerdictViolation},
			{ControlID: "CTL.UNKNOWN.001", AssetID: "res-2", Verdict: evaluation.VerdictViolation},
		},
	}

	enriched, err := appeval.Enrich(enricher, nil, &result)
	if err != nil {
		t.Fatal(err)
	}
	data, err := w.MarshalFindings(&enriched)
	if err != nil {
		t.Fatalf("MarshalFindings() error = %v", err)
	}

	out := string(data)
	for _, want := range []string{"By domain:", "- aws_iam: 0 (1 undecided)\n", "- aws_s3: 1 (2 undecided)\n", "- unknown: 1\n"} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in output:\n%s", want, out)
		}
	}
}
