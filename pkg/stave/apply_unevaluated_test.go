package stave

import (
	"context"
	"testing"
	"time"
)

// safe-bucket has no acl_public_read, the only field the fixture's
// control reads, so its pass is vacuous and it must be reported.
func TestApply_ReportsUnevaluatedAssets(t *testing.T) {
	a, err := Apply(context.Background(), Config{
		SnapshotsDir: "../../testdata/e2e/e2e-s3-acl-recon/observations",
		ControlsDir:  "../../testdata/e2e/e2e-s3-acl-recon/controls",
		MaxUnsafe:    168 * time.Hour,
		EvalTime:     time.Date(2026, 1, 11, 0, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatal(err)
	}
	want := UnevaluatedAsset{AssetID: "safe-bucket", AssetType: "aws_s3_bucket"}
	if len(a.UnevaluatedAssets) != 1 || a.UnevaluatedAssets[0] != want {
		t.Fatalf("UnevaluatedAssets = %+v, want [%+v]", a.UnevaluatedAssets, want)
	}
	if a.Summary.Unevaluated != 1 {
		t.Errorf("Summary.Unevaluated = %d, want 1", a.Summary.Unevaluated)
	}
}
