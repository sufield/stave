package eval

import (
	"errors"
	"testing"

	contractvalidator "github.com/sufield/stave/internal/contracts/validator"
	"github.com/sufield/stave/internal/core/asset"
	"github.com/sufield/stave/internal/core/evaluation"
)

func TestCheckFindingAssets(t *testing.T) {
	snaps := []asset.Snapshot{{Assets: []asset.Asset{{ID: "a1"}}}}
	ok := &evaluation.ComplianceReport{Findings: []evaluation.Finding{{AssetID: "a1"}}}
	if err := checkFindingAssets(ok, snaps); err != nil {
		t.Fatalf("known asset: %v", err)
	}
	for name, r := range map[string]*evaluation.ComplianceReport{
		"finding":       {Findings: []evaluation.Finding{{AssetID: "ghost"}}},
		"indeterminate": {IndeterminateFindings: []evaluation.Finding{{AssetID: "ghost"}}},
		"marker":        {MarkerFindings: []evaluation.Finding{{AssetID: "ghost"}}},
	} {
		if err := checkFindingAssets(r, snaps); !errors.Is(err, contractvalidator.ErrOutputContractFailed) {
			t.Errorf("%s on unknown asset: got %v, want ErrOutputContractFailed", name, err)
		}
	}
}
