package stave_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/sufield/stave/pkg/stave"
)

// lordofheavenSnapshots is the observation fixture both prototypes
// run against. Resolved relative to the test binary's package dir
// (pkg/stave) by the Go test runner.
const lordofheavenSnapshots = "../../testdata/e2e/e2e-disclosure-lordofheaven-2025/observations"

// frozenNow is the deterministic evaluation clock the prototypes
// and this test use. Matches the lordofheaven fixture's expected
// post-gate count.
var frozenNow = time.Date(2026, 1, 11, 0, 0, 0, 0, time.UTC)

// TestApply_LordofheavenBuiltinControls runs the library against
// the lordofheaven snapshot using the embedded builtin catalog
// (Config.ControlsDir empty). The expected shape is foundational
// for both prototypes: 50 findings after asset-type gating + the
// collector's per-FindingID dedup, 26 Issues after consolidation,
// NON_COMPLIANT status. The numbers changed:
//
//   - 62/23 → 54/18 once ExceedsSLA was changed to strict-greater.
//   - 54 → 42 once the AssessmentCollector started deduplicating by
//     FindingID across RecordFindings calls (Phase 18).
//   - 42/18 → 38/14 once the prefix-exposure evaluator stopped
//     treating missing evidence as VIOLATION (now INCONCLUSIVE),
//     and INCOMPLETE controls gained applicable_asset_types scoping.
//   - 38/14 → 50/26 after new controls (EC2 account toggles,
//     expanded S3/SNS/SQS/Lambda policy families).
//   - 50/26 → 54/30 after GuardDuty coverage controls
//     (CTL.GUARDDUTY.ORG.MEMBERS.001, CTL.GUARDDUTY.REGION.COVERAGE.001).
//   - 54/30 → 142/114 after IAM resolver fixes: PrivilegeLevelUnknown
//     for incomplete resolutions, case-insensitive action matching,
//     empty permission boundary = deny-all (AWS semantics). These
//     surface chains/violations that were previously invisible due
//     to case mismatch and silent privilege-level defaults.
//   - 142/114 → 46/22 after applicable_asset_types backfill scoped
//     non-S3 controls (IAM, Lambda, GuardDuty, etc.) away from this
//     S3-only fixture. Only S3 controls fire on aws_s3_bucket assets.
//   - 46/22 → 27/9 after indeterminate separation: findings where
//     the predicate references an absent field move to
//     IndeterminateFindings (not exposed in the public Assessment).
//   - 27/9 → 38/14 after EvalVersion bump (stave-cel/1.2):
//     disjunction-aware IsIndeterminate restored confirmed status to
//     findings where at least one any-branch has present data.
//   - 38/14 → 30/9 once CTL.S3.GOVERNANCE.001 and CTL.S3.OWNERSHIP.001
//     became undecided on the 4 buckets: this snapshot has neither their
//     tags nor their object ownership.
func TestApply_LordofheavenBuiltinControls(t *testing.T) {
	const wantFindings = 30
	const wantIssues = 9

	a, err := stave.Apply(context.Background(), stave.Config{
		SnapshotsDir: lordofheavenSnapshots,
		EvalTime:     frozenNow,
	})
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}

	if got := len(a.Findings); got != wantFindings {
		t.Errorf("findings: got %d, want %d", got, wantFindings)
	}
	if got := len(a.Issues); got != wantIssues {
		t.Errorf("issues: got %d, want %d", got, wantIssues)
	}
	if a.Status != stave.StatusNonCompliant {
		t.Errorf("status: got %q, want %q", a.Status, stave.StatusNonCompliant)
	}

	// Bucket-intent's exit condition: CTL.S3.PUBLIC.001 must be
	// present with Classification == StateAssertion on the
	// writable buckets.
	found := false
	for _, f := range a.Findings {
		if f.ControlID != "CTL.S3.PUBLIC.001" {
			continue
		}
		if f.AssetID != "gov-writable-bucket-1" {
			continue
		}
		if f.Classification != stave.StateAssertion {
			t.Errorf("classification: got %q, want %q", f.Classification, stave.StateAssertion)
		}
		if f.Severity != stave.SeverityCritical {
			t.Errorf("severity: got %q, want %q", f.Severity, stave.SeverityCritical)
		}
		found = true
		break
	}
	if !found {
		t.Error("expected CTL.S3.PUBLIC.001 on gov-writable-bucket-1, not found")
	}
}

// TestApply_FailsWithoutSnapshotsDir confirms the library rejects a
// zero-value Config.
func TestApply_FailsWithoutSnapshotsDir(t *testing.T) {
	_, err := stave.Apply(context.Background(), stave.Config{})
	if err == nil {
		t.Fatal("expected error for empty SnapshotsDir, got nil")
	}
	if !strings.Contains(err.Error(), "SnapshotsDir") {
		t.Errorf("error should mention SnapshotsDir: %v", err)
	}
}

// TestApply_FamilyTemplateInheritance verifies that findings for controls
// without per-control triage overrides inherit infection/failure from
// their family template and get derived defects from predicate analysis.
func TestApply_FamilyTemplateInheritance(t *testing.T) {
	a, err := stave.Apply(context.Background(), stave.Config{
		SnapshotsDir: lordofheavenSnapshots,
		EvalTime:     frozenNow,
	})
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}

	var withDefect, withoutDefect int
	for _, f := range a.Findings {
		if f.Infection != "" {
			if f.Defect != "" {
				withDefect++
			} else {
				withoutDefect++
			}
		}
	}
	t.Logf("findings: %d with defect, %d with infection-only (no derivable defect)", withDefect, withoutDefect)

	for _, f := range a.Findings {
		if f.ControlID == "CTL.S3.PUBLIC.LIST.001" {
			if f.Infection == "" {
				t.Error("CTL.S3.PUBLIC.LIST.001 should inherit infection from CTL.S3 family template")
			}
			if f.Failure == "" {
				t.Error("CTL.S3.PUBLIC.LIST.001 should inherit failure from CTL.S3 family template")
			}
			if f.Defect == "" {
				t.Error("CTL.S3.PUBLIC.LIST.001 should have derived defect from predicate")
			}
			return
		}
	}
	t.Error("CTL.S3.PUBLIC.LIST.001 not found in findings")
}

// TestApply_ReturnsTypedValues confirms that a consumer reading
// assessment fields gets the typed IDs the library promises — the
// core primitive-obsession reduction the package exists to deliver.
func TestApply_ReturnsTypedValues(t *testing.T) {
	a, err := stave.Apply(context.Background(), stave.Config{
		SnapshotsDir: lordofheavenSnapshots,
		EvalTime:     frozenNow,
	})
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if len(a.Findings) == 0 {
		t.Fatal("expected at least one finding")
	}

	f := a.Findings[0]
	if f.ControlID == "" || f.AssetID == "" || f.Classification == "" {
		t.Errorf("expected non-zero typed IDs: cid=%q aid=%q cls=%q",
			f.ControlID, f.AssetID, f.Classification)
	}
}
