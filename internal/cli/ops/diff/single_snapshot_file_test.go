package diff

import (
	"testing"
)

// Commands that take one snapshot file must accept a plain obs.v0.1
// snapshot (top-level "assets"), not only a bundle.
const (
	singleSnapBefore = "../../../../testdata/e2e/e2e-forge-acm-cert-expiry-pass/observations/2026-01-01T000000Z.json"
	singleSnapAfter  = "../../../../testdata/e2e/e2e-forge-acm-cert-expiry-fail/observations/2026-01-01T000000Z.json"
)

func TestSingleSnapshotFile_Diff(t *testing.T) {
	if _, err := DiffSnapshotBundles(singleSnapBefore, singleSnapAfter, "json", false); err != nil {
		t.Fatalf("DiffSnapshotBundles on single snapshots: %v", err)
	}
}
