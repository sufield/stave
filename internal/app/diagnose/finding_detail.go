package diagnose

import (
	"errors"
	"fmt"
	"strings"

	"github.com/sufield/stave/internal/core/asset"
	"github.com/sufield/stave/internal/core/contracts"
	policy "github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/internal/core/evaluation"
	"github.com/sufield/stave/internal/core/evaluation/remediation"
	"github.com/sufield/stave/internal/core/kernel"
	"github.com/sufield/stave/internal/core/ports"
)

// FindingDetailInput holds everything needed to build a FindingDetail.
type FindingDetailInput struct {
	ControlID    kernel.ControlID
	AssetID      asset.ID
	Controls     policy.ControlDefinitions
	Snapshots    []asset.Snapshot
	Result       *evaluation.ComplianceReport
	TraceBuilder evaluation.FindingTraceBuilder
	IDGen        ports.IdentityGenerator
}

// BuildFindingDetail delegates to the Result aggregate, injecting the
// trace builder provided by the caller.
func BuildFindingDetail(input FindingDetailInput) (*evaluation.FindingDetail, error) {
	if input.Result != nil {
		for i := range input.Result.IndeterminateFindings {
			f := &input.Result.IndeterminateFindings[i]
			if f.ControlID != input.ControlID || f.AssetID != input.AssetID {
				continue
			}
			why, fix := f.InconclusiveReason, "add the snapshots that the control needs"
			if missing := f.MissingFields(); len(missing) > 0 {
				why, fix = "the snapshot lacks "+strings.Join(missing, ", "), "add these fields to the snapshot"
			}
			return nil, fmt.Errorf("%w: control %s is undecided on asset %s, so there is no violation to explain: %s.\nFix: %s, then rerun",
				contracts.ErrInvalidInput, input.ControlID, input.AssetID, why, fix)
		}
	}
	detail, err := remediation.BuildFindingDetail(input.Result, evaluation.FindingDetailRequest{
		ControlID:    input.ControlID,
		AssetID:      input.AssetID,
		Controls:     input.Controls,
		Snapshots:    input.Snapshots,
		TraceBuilder: input.TraceBuilder,
	}, input.IDGen)
	if err != nil {
		if errors.Is(err, remediation.ErrFindingNotFound) {
			return nil, contracts.NewFixableError(err,
				"Copy both IDs from a finding in the report of `stave apply --include-atomic`.",
				"This control has no finding on this asset.")
		}
		return nil, fmt.Errorf("build finding detail for %s/%s: %w", input.ControlID, input.AssetID, err)
	}
	return detail, nil
}
