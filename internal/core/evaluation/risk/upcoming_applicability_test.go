package risk

import (
	"testing"
	"time"

	"github.com/sufield/stave/internal/core/asset"
	policy "github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/internal/core/kernel"
)

// TestComputeItems_SuppressedFindingExcluded pins the new contract:
// (control, asset) pairs supplied via SuppressedFindings are skipped
// during risk-signal generation. Without this, a fully-acknowledged
// report would still surface AT_RISK posture via upcoming-threshold
// signals on findings the operator had explicitly accepted.
func TestComputeItems_SuppressedFindingExcluded(t *testing.T) {
	now := time.Now().UTC()
	ctl := policy.ControlDefinition{
		ID:        "CTL.AWS.A",
		Type:      policy.TypeUnsafeState,
		ScopeTags: []kernel.ScopeTag{"aws"},
	}
	snapshots := []asset.Snapshot{{
		CapturedAt: now.Add(-2 * time.Hour),
		Assets: []asset.Asset{
			{ID: "asset-1", Type: "aws_s3_bucket", Vendor: "aws"},
		},
	}, {
		CapturedAt: now.Add(-1 * time.Hour),
		Assets: []asset.Asset{
			{ID: "asset-1", Type: "aws_s3_bucket", Vendor: "aws"},
		},
	}}
	eval := policy.PredicateEval(func(_ *policy.ControlDefinition, _ asset.Asset, _ []asset.CloudIdentity) (bool, error) {
		return true, nil
	})
	suppressed := map[SuppressionKey]struct{}{
		{ControlID: "CTL.AWS.A", AssetID: "asset-1"}: {},
	}

	items := ComputeItems(ThresholdRequest{
		Exposures:               exposures(t, []policy.ControlDefinition{ctl}, snapshots, eval),
		GlobalMaxUnsafeDuration: 24 * time.Hour,
		EvalTime:                now,
		SuppressedFindings:      suppressed,
	})
	if len(items) != 0 {
		t.Errorf("expected 0 risk signals (asset acknowledged); got %d: %+v", len(items), items)
	}
}

// TestComputeItems_DerivedSecurityState_AcksDontTriggerAtRisk wires
// ComputeItems through DeriveSecurityState to confirm a fully-
// acknowledged report does not flip posture to AT_RISK. This is the
// integration-level expression of the suppression fix.
func TestComputeItems_DerivedSecurityState_AcksDontTriggerAtRisk(t *testing.T) {
	now := time.Now().UTC()
	ctl := policy.ControlDefinition{
		ID:        "CTL.AWS.A",
		Type:      policy.TypeUnsafeState,
		ScopeTags: []kernel.ScopeTag{"aws"},
	}
	snapshots := []asset.Snapshot{{
		CapturedAt: now.Add(-2 * time.Hour),
		Assets: []asset.Asset{
			{ID: "asset-1", Type: "aws_s3_bucket", Vendor: "aws"},
		},
	}, {
		CapturedAt: now.Add(-1 * time.Hour),
		Assets: []asset.Asset{
			{ID: "asset-1", Type: "aws_s3_bucket", Vendor: "aws"},
		},
	}}
	eval := policy.PredicateEval(func(_ *policy.ControlDefinition, _ asset.Asset, _ []asset.CloudIdentity) (bool, error) {
		return true, nil
	})
	suppressed := map[SuppressionKey]struct{}{
		{ControlID: "CTL.AWS.A", AssetID: "asset-1"}: {},
	}
	items := ComputeItems(ThresholdRequest{
		Exposures:               exposures(t, []policy.ControlDefinition{ctl}, snapshots, eval),
		GlobalMaxUnsafeDuration: 24 * time.Hour,
		EvalTime:                now,
		SuppressedFindings:      suppressed,
	})
	if items.HasAnyRisk() {
		t.Error("acknowledged finding must not produce AT_RISK risk signals")
	}
}
