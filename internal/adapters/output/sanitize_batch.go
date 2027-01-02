package output

import (
	"slices"

	"github.com/sufield/stave/internal/core/asset"
	"github.com/sufield/stave/internal/core/evaluation"
	"github.com/sufield/stave/internal/core/kernel"
	"github.com/sufield/stave/internal/core/predicate"
	"github.com/sufield/stave/internal/core/reporting"
	"github.com/sufield/stave/internal/sanitize"
)

// SanitizeComparison masks, in place, the findings that a comparison of two
// evaluations lists.
func SanitizeComparison(s *sanitize.Sanitizer, lists ...[]reporting.BaselineFinding) {
	for _, list := range lists {
		for i := range list {
			list[i].AssetID = s.ID(list[i].AssetID)
			list[i].FindingID = s.ID(list[i].FindingID) // a hash of the asset ID
			list[i].MissingFields = predicate.MaskAssets(list[i].MissingFields, s.ID)
		}
	}
}

// SanitizeBaselineEntries returns copies with asset IDs sanitized.
func SanitizeBaselineEntries(s kernel.Sanitizer, entries []evaluation.BaselineEntry) []evaluation.BaselineEntry {
	if s == nil || len(entries) == 0 {
		return entries
	}
	res := slices.Clone(entries)
	for i := range res {
		res[i].AssetID = asset.ID(s.ID(string(res[i].AssetID)))
	}
	return res
}

// SanitizeObservationDelta returns a copy with asset IDs and changed values sanitized.
func SanitizeObservationDelta(s kernel.Sanitizer, delta asset.InfrastructureDrift) asset.InfrastructureDrift {
	if s == nil || !delta.HasChanges() {
		return delta
	}
	changes := make([]asset.AssetChange, len(delta.Changes))
	for i, c := range delta.Changes {
		c.AssetID = asset.ID(s.ID(string(c.AssetID)))
		if len(c.Drifts) > 0 {
			drifts := make([]asset.ConfigurationDrift, len(c.Drifts))
			for j, d := range c.Drifts {
				drifts[j] = asset.ConfigurationDrift{
					Attribute: kernel.SanitizePropertyPath(d.Attribute, s),
					OldValue:  kernel.SanitizeValue(d.OldValue, s),
					NewValue:  kernel.SanitizeValue(d.NewValue, s),
				}
			}
			c.Drifts = drifts
		}
		changes[i] = c
	}
	delta.Changes = changes
	return delta
}
