package engine

import (
	"context"
	"testing"
	"time"

	"github.com/sufield/stave/internal/core/asset"
	policy "github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/internal/core/evaluation"
	"github.com/sufield/stave/internal/core/kernel"
	"github.com/sufield/stave/internal/core/predicate"
	"github.com/sufield/stave/internal/testutil"
)

// An asset is unevaluated when no control applies to its type, or when
// every control that applies reads none of its fields (a vacuous pass).
func TestAssess_ReportsUnevaluatedAssets(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	ctl := newTestControl("CTL.S3.PUBLIC.001").typed(policy.TypeUnsafeState).build()
	ctl.ApplicableAssetTypes = []kernel.AssetType{"aws_s3_bucket"}
	ctl.UnsafePredicate = policy.UnsafePredicate{Any: []policy.PredicateRule{
		{Field: predicate.NewFieldPath("properties.storage.access.public_read")},
	}}

	assets := []asset.Asset{
		{ID: "read-bucket", Type: "aws_s3_bucket", Vendor: "aws", Properties: map[string]any{
			"storage": map[string]any{"access": map[string]any{"public_read": false}},
		}},
		{ID: "bare-bucket", Type: "aws_s3_bucket", Vendor: "aws", Properties: map[string]any{
			"storage": map[string]any{"name": "bare-bucket"},
		}},
		{ID: "dns-1", Type: "dns_record", Vendor: "aws"},
	}
	snaps := []asset.Snapshot{
		{CapturedAt: base, Assets: assets},
		{CapturedAt: base.Add(24 * time.Hour), Assets: assets},
	}

	a := newTestAssessor().
		withClock(base.Add(24 * time.Hour)).
		withControls(ctl).
		alwaysSafe().
		build()

	result, err := a.Assess(context.Background(), snaps)
	testutil.AssertNoError(t, err)

	want := []evaluation.UnevaluatedAsset{
		{AssetID: "bare-bucket", AssetType: "aws_s3_bucket"},
		{AssetID: "dns-1", AssetType: "dns_record"},
	}
	if len(result.UnevaluatedAssets) != len(want) {
		t.Fatalf("UnevaluatedAssets = %v, want %v", result.UnevaluatedAssets, want)
	}
	for i := range want {
		if result.UnevaluatedAssets[i] != want[i] {
			t.Errorf("UnevaluatedAssets[%d] = %v, want %v", i, result.UnevaluatedAssets[i], want[i])
		}
	}
	if result.Summary.Unevaluated != 2 {
		t.Errorf("Summary.Unevaluated = %d, want 2", result.Summary.Unevaluated)
	}
	// Only read-bucket was evaluated; bare-bucket was seen by a control
	// that read none of its fields, and no control applies to dns-1.
	if result.Summary.TotalAssets != 1 {
		t.Errorf("Summary.TotalAssets = %d, want 1 (evaluated assets only)", result.Summary.TotalAssets)
	}
}
