package output

import (
	"github.com/sufield/stave/internal/core/asset"
	"github.com/sufield/stave/internal/core/evaluation"
	"github.com/sufield/stave/internal/core/kernel"
)

// SanitizeBaselineEntries returns copies with asset IDs sanitized.
func SanitizeBaselineEntries(s kernel.Sanitizer, entries []evaluation.BaselineEntry) []evaluation.BaselineEntry {
	if s == nil || len(entries) == 0 {
		return entries
	}
	res := make([]evaluation.BaselineEntry, len(entries))
	for i, e := range entries {
		e.AssetID = asset.ID(s.ID(string(e.AssetID)))
		res[i] = e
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
