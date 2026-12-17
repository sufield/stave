package stave

import (
	"context"
	"testing"
	"time"
)

// Commands that take one snapshot file must accept a plain obs.v0.1
// snapshot (top-level "assets"), not only a bundle.
const (
	singleSnapBefore = "../../testdata/e2e/e2e-forge-acm-cert-expiry-pass/observations/2026-01-01T000000Z.json"
	singleSnapAfter  = "../../testdata/e2e/e2e-forge-acm-cert-expiry-fail/observations/2026-01-01T000000Z.json"
)

func TestSingleSnapshotFile_Sanitize(t *testing.T) {
	if _, _, err := SanitizeSnapshot(singleSnapAfter, "", ""); err != nil {
		t.Fatalf("SanitizeSnapshot on a single snapshot: %v", err)
	}
}

func TestSingleSnapshotFile_Diff(t *testing.T) {
	if _, err := DiffSnapshotBundles(singleSnapBefore, singleSnapAfter, "json"); err != nil {
		t.Fatalf("DiffSnapshotBundles on single snapshots: %v", err)
	}
}

func TestSingleSnapshotFile_FieldCoverage(t *testing.T) {
	now := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
	if _, _, err := AnalyzeFieldCoverage(context.Background(), singleSnapAfter, "", "json", now); err != nil {
		t.Fatalf("AnalyzeFieldCoverage on a single snapshot: %v", err)
	}
}
