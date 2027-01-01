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
	if n := len(result.UnevaluatedAssets); n != 2 {
		t.Errorf("UnevaluatedAssets = %d, want 2", n)
	}
}

// A control that names no asset type and lacks the fields to decide must not
// pass: near misses would show it as a safeguard that holds.
func TestAssess_UntypedControlWithoutDataDoesNotPass(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	ctl := newTestControl("CTL.TEST.ANY.001").typed(policy.TypeUnsafeState).build()
	ctl.UnsafePredicate = policy.UnsafePredicate{All: []policy.PredicateRule{leaf("properties.public", predicate.OpEq, true)}}
	assets := []asset.Asset{
		{ID: "bare", Type: "aws_s3_bucket", Vendor: "aws", Properties: map[string]any{"name": "bare"}},
		{ID: "private", Type: "aws_s3_bucket", Vendor: "aws", Properties: map[string]any{"public": false}},
	}
	a := newTestAssessor().withClock(base.Add(24 * time.Hour)).withControls(ctl).alwaysSafe().build()
	result, err := a.Assess(context.Background(), []asset.Snapshot{
		{CapturedAt: base, Assets: assets}, {CapturedAt: base.Add(24 * time.Hour), Assets: assets},
	})
	testutil.AssertNoError(t, err)
	want := map[asset.ID]evaluation.Verdict{"bare": evaluation.VerdictNotApplicable, "private": evaluation.VerdictPass}
	if len(result.Checks) != len(want) {
		t.Fatalf("checks = %v, want one for each asset", result.Checks)
	}
	for i := range result.Checks {
		if c := &result.Checks[i]; c.Verdict != want[c.AssetID] {
			t.Errorf("%s: %s, want %s", c.AssetID, c.Verdict, want[c.AssetID])
		}
	}
}
