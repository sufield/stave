// Package readiness produces a pre-evaluation report describing
// what Stave's catalog CAN'T detect against a given observation
// snapshot, due to missing collector domains. The report is
// advisory: it does not gate stave apply, and it does not run
// the evaluation engine. It answers "is the snapshot rich enough
// to exercise Stave's detection capability?" not "is the
// snapshot finding violations?"
//
// Phase 1 scope: observation-coverage and chain-effectiveness
// only. Two further dimensions named in the original design —
// intent declarations (data_classification tags, role-type
// labels, vendor_registry.yaml presence) and foundational
// configurations (CloudTrail enabled, IMDSv2 enforced, GuardDuty
// baseline) — are deferred. Both require per-control predicate
// inspection or a separate "foundational requirements" registry
// that the current catalog does not expose, and shipping them
// before that data is in place would produce false-precision
// output.
package readiness

import "github.com/sufield/stave/internal/core/kernel"

// Report lists, for one set of snapshots, which asset types were
// observed and whether each control and chain can fire against them.
// It carries rows only: counts, shares and what to collect first are
// left to the consumer (e.g. DuckDB over the JSON).
type Report struct {
	// ObservedAssetTypes are the asset types present in the latest
	// snapshot of each source, sorted.
	ObservedAssetTypes []kernel.AssetType `json:"observed_asset_types"`
	Controls           []ControlReadiness `json:"controls"`
	Chains             []ChainReadiness   `json:"chains"`
	// MissingFields lists, per control and observed asset type, each field
	// the control reads that no snapshot carries: what the transform must
	// add for the control to decide.
	MissingFields []MissingField `json:"missing_fields"`
}

// MissingField is one field a control reads that the snapshots lack.
type MissingField struct {
	ControlID kernel.ControlID `json:"control_id"`
	AssetType kernel.AssetType `json:"asset_type"`
	Field     string           `json:"field"`
}

// Status says whether a control or chain can fire on the snapshot.
type Status string

// Readiness statuses.
const (
	// StatusCanFire: an applicable asset type was observed (for a
	// chain: every member can fire).
	StatusCanFire Status = "can_fire"
	// StatusBlocked: none of the applicable asset types was observed
	// (for a chain: at least one member is blocked).
	StatusBlocked Status = "blocked"
	// StatusIndeterminate: the control declares no
	// applicable_asset_types (for a chain: a member is indeterminate
	// or unknown and none is blocked).
	StatusIndeterminate Status = "indeterminate"
)

// ControlReadiness is one control's row.
type ControlReadiness struct {
	ControlID            kernel.ControlID   `json:"control_id"`
	Status               Status             `json:"status"`
	ApplicableAssetTypes []kernel.AssetType `json:"applicable_asset_types,omitempty"`
}

// ChainReadiness is one chain's row. BlockedBy lists the blocked
// members; IndeterminateMembers lists members that declare no
// applicable_asset_types or are not in the catalog.
type ChainReadiness struct {
	ChainID              kernel.ChainID     `json:"chain_id"`
	Status               Status             `json:"status"`
	BlockedBy            []kernel.ControlID `json:"blocked_by,omitempty"`
	IndeterminateMembers []kernel.ControlID `json:"indeterminate_members,omitempty"`
}
