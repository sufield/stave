package eval

import (
	"fmt"

	contractvalidator "github.com/sufield/stave/internal/contracts/validator"
	"github.com/sufield/stave/internal/core/asset"
	"github.com/sufield/stave/internal/core/evaluation"
)

// checkFindingAssets enforces an output rule a schema cannot express: every
// finding names an asset that is in the input. A finding about an asset
// Stave never saw is a Stave bug, so it fails as an output contract error.
func checkFindingAssets(report *evaluation.ComplianceReport, snapshots []asset.Snapshot) error {
	seen := make(map[asset.ID]bool)
	for i := range snapshots {
		for j := range snapshots[i].Assets {
			seen[snapshots[i].Assets[j].ID] = true
		}
	}
	for _, list := range [][]evaluation.Finding{report.Findings, report.IndeterminateFindings, report.MarkerFindings} {
		for i := range list {
			if id := list[i].AssetID; !seen[id] {
				return fmt.Errorf("%w: %s finding names asset %q, which is not in the input",
					contractvalidator.ErrOutputContractFailed, list[i].ControlID, id)
			}
		}
	}
	return nil
}
