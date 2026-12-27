package risk

import (
	"testing"
	"time"

	"github.com/sufield/stave/internal/core/asset"
	policy "github.com/sufield/stave/internal/core/controldef"
)

func TestComputeItems_DisappearingAsset(t *testing.T) {
	ctl := policy.ControlDefinition{
		ID:   "CTL.TEST.001",
		Type: policy.TypeUnsafeDuration,
		Params: policy.NewParams(map[string]any{
			"max_unsafe_duration": "1h",
		}),
	}
	ctl.Prepare()

	now := time.Now().UTC()
	t1 := now.Add(-2 * time.Hour)
	t2 := now.Add(-1 * time.Hour)

	// Snapshot 1: Asset A is UNSAFE
	snap1 := asset.Snapshot{
		CapturedAt: t1,
		Assets: []asset.Asset{
			{ID: "asset-a", Type: "test-type"},
		},
	}

	// Snapshot 2: Asset A is MISSING (e.g. deleted but not remediated, or lost visibility)
	snap2 := asset.Snapshot{
		CapturedAt: t2,
		Assets:     []asset.Asset{},
	}

	req := ThresholdRequest{
		Exposures: exposures(t, []policy.ControlDefinition{ctl}, []asset.Snapshot{snap1, snap2}, func(ctl *policy.ControlDefinition, a asset.Asset, identities []asset.CloudIdentity) (bool, error) {
			// Always unsafe for this test
			return true, nil
		}),
		GlobalMaxUnsafeDuration: 24 * time.Hour,
		EvalTime:                now,
	}

	items := ComputeItems(req)

	// A disappearing asset preserves its streak.
	// Absence is not remediation — the asset may have been deleted
	// without being fixed. The streak should be frozen, not reset.
	found := false
	for _, item := range items {
		if item.AssetID == "asset-a" {
			found = true
		}
	}

	if !found {
		t.Errorf("disappearing asset should preserve its risk streak — absence is not remediation")
	}
}
