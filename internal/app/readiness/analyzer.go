package readiness

import (
	"maps"
	"slices"

	"github.com/sufield/stave/internal/app/fieldcov"
	"github.com/sufield/stave/internal/core/asset"
	policy "github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/internal/core/kernel"
)

// Analyze reports which asset types the snapshots contain and whether
// each control and chain can fire against them. It does NOT call the
// evaluation engine: it compares observed asset types with each
// control's ApplicableAssetTypes (the field the engine uses to pick
// assets per control).
func Analyze(controls []policy.ControlDefinition, chains []policy.ChainDefinition, snapshots asset.Snapshots) Report {
	observedSet := observed(snapshots)
	report := Report{
		ObservedAssetTypes: slices.Sorted(maps.Keys(observedSet)),
		Controls:           make([]ControlReadiness, len(controls)),
		Chains:             make([]ChainReadiness, len(chains)),
	}
	status := make(map[kernel.ControlID]Status, len(controls))
	for i := range controls {
		c := &controls[i]
		s := controlStatus(c.ApplicableAssetTypes, observedSet)
		status[c.ID] = s
		report.Controls[i] = ControlReadiness{ControlID: c.ID, Status: s, ApplicableAssetTypes: c.ApplicableAssetTypes}
	}
	for i := range chains {
		report.Chains[i] = chainReadiness(&chains[i], status)
	}
	report.MissingFields = missingFields(controls, snapshots, observedSet)
	return report
}

// missingFields turns fieldcov's per-control missing fields into one row
// per observed applicable asset type and field.
func missingFields(controls []policy.ControlDefinition, snapshots asset.Snapshots, observedSet map[kernel.AssetType]bool) []MissingField {
	byID := make(map[kernel.ControlID]*policy.ControlDefinition, len(controls))
	for i := range controls {
		byID[controls[i].ID] = &controls[i]
	}
	out := []MissingField{}
	for _, r := range fieldcov.Analyze(fieldcov.AnalyzeInput{Controls: controls, Snapshots: snapshots}) {
		c := byID[r.ControlID]
		if c == nil {
			continue
		}
		for _, t := range c.ApplicableAssetTypes {
			if !observedSet[t] {
				continue
			}
			for _, f := range r.MissingFields {
				out = append(out, MissingField{ControlID: r.ControlID, AssetType: t, Field: string(f)})
			}
		}
	}
	return out
}

// observed returns the asset types in the latest snapshot of each
// source. Older snapshots of a source are ignored so an asset deleted
// since does not count as observed.
func observed(snapshots asset.Snapshots) map[kernel.AssetType]bool {
	latestBySource := map[asset.SnapshotSource]*asset.Snapshot{}
	for i := range snapshots {
		s := &snapshots[i]
		if prev, ok := latestBySource[s.Source]; !ok || s.CapturedAt.After(prev.CapturedAt) {
			latestBySource[s.Source] = s
		}
	}
	out := map[kernel.AssetType]bool{}
	for _, snap := range latestBySource {
		for j := range snap.Assets {
			out[snap.Assets[j].Type] = true
		}
	}
	return out
}

func controlStatus(applicable []kernel.AssetType, observed map[kernel.AssetType]bool) Status {
	if len(applicable) == 0 {
		return StatusIndeterminate
	}
	for _, t := range applicable {
		if observed[t] {
			return StatusCanFire
		}
	}
	return StatusBlocked
}

// chainReadiness: a chain can fire only if every member can. A blocked
// member blocks it; otherwise an indeterminate or unknown member makes
// it indeterminate.
func chainReadiness(chain *policy.ChainDefinition, status map[kernel.ControlID]Status) ChainReadiness {
	row := ChainReadiness{ChainID: chain.ID, Status: StatusCanFire}
	for _, id := range chain.ControlIDs {
		switch s, ok := status[id]; {
		case !ok || s == StatusIndeterminate:
			row.IndeterminateMembers = append(row.IndeterminateMembers, id)
		case s == StatusBlocked:
			row.BlockedBy = append(row.BlockedBy, id)
		}
	}
	switch {
	case len(row.BlockedBy) > 0:
		row.Status = StatusBlocked
	case len(row.IndeterminateMembers) > 0:
		row.Status = StatusIndeterminate
	}
	return row
}
