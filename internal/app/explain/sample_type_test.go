package explain

import (
	"slices"
	"testing"

	"github.com/sufield/stave/internal/adapters/controls/builtin"
	"github.com/sufield/stave/internal/adapters/predicate"
	"github.com/sufield/stave/internal/core/kernel"
)

// The sample snapshot must be one that the control can evaluate.
func TestSampleFitsEveryControl(t *testing.T) {
	controls, err := builtin.NewControlStore(builtin.EmbeddedFS(), "embedded",
		builtin.WithAliasResolver(predicate.ResolverFunc())).All()
	if err != nil {
		t.Fatal(err)
	}
	if len(controls) == 0 {
		t.Fatal("no controls")
	}
	for i := range controls {
		ctl := &controls[i]
		sample := analyze(ctl).MinimalObservation.(map[string]any)["assets"].([]map[string]any)[0]
		assetType, vendor := kernel.AssetType(sample["type"].(string)), kernel.Vendor(sample["vendor"].(string))
		if ctl.HasApplicableAssetTypes() && !slices.Contains(ctl.ApplicableAssetTypes, assetType) {
			t.Errorf("%s: the sample's type %s isn't one of %v", ctl.ID, assetType, ctl.ApplicableAssetTypes)
		}
		if !kernel.AppliesToVendor(ctl.ScopeTags, vendor) {
			t.Errorf("%s: doesn't apply to the sample's vendor %s", ctl.ID, vendor)
		}
	}
}
