package risk

import (
	"cmp"
	"slices"
	"time"

	"github.com/sufield/stave/internal/core/asset"
	policy "github.com/sufield/stave/internal/core/controldef"
	findingsdata "github.com/sufield/stave/internal/core/findings"
	"github.com/sufield/stave/internal/core/kernel"
)

// Exposure is a control that found an asset unsafe, with the asset's
// history under that control. The engine records one only when it decided
// the check: never for an exempted asset or an undecided control.
type Exposure struct {
	Control   *policy.ControlDefinition
	Lifecycle *asset.ExposureLifecycle
}

// ThresholdRequest provides the inputs required to compute upcoming risk.
type ThresholdRequest struct {
	Exposures               []Exposure
	GlobalMaxUnsafeDuration time.Duration
	EvalTime                time.Time
	// SuppressedFindings is an optional set of (controlID, assetID)
	// pairs that have been excepted or acknowledged at the report
	// boundary. ComputeItems skips matching items so a fully-
	// acknowledged report does not produce AT_RISK posture via
	// upcoming threshold signals.
	SuppressedFindings map[SuppressionKey]struct{}
}

// SuppressionKey is the (control, asset) tuple used to mark a finding
// as already accepted by the operator (via security exception or
// acknowledgment) so risk signal computation can skip it.
type SuppressionKey struct {
	ControlID kernel.ControlID
	AssetID   asset.ID
}

// ComputeItems returns the time limit of each exposure, most urgent first.
// It decides only the deadline: whether the asset is unsafe was decided by
// the engine, once, for findings and risk signals alike.
func ComputeItems(req ThresholdRequest) findingsdata.ThresholdItems {
	var items findingsdata.ThresholdItems
	for _, e := range req.Exposures {
		id := e.Lifecycle.ID()
		if _, suppressed := req.SuppressedFindings[SuppressionKey{ControlID: e.Control.ID, AssetID: id}]; suppressed {
			continue
		}
		threshold := e.Control.EffectiveMaxUnsafeDuration(req.GlobalMaxUnsafeDuration)
		firstUnsafeAt := e.Lifecycle.FirstExposedAt().UTC()
		dueAt := firstUnsafeAt.Add(threshold)
		items = append(items, findingsdata.ThresholdItem{
			DueAt:          dueAt,
			Status:         classifyStatus(req.EvalTime, dueAt),
			Remaining:      dueAt.Sub(req.EvalTime),
			ControlID:      e.Control.ID,
			AssetID:        id,
			AssetType:      e.Lifecycle.Asset().Type,
			FirstUnsafeAt:  firstUnsafeAt,
			LastSeenUnsafe: e.Lifecycle.LastObservedAt().UTC(),
			Threshold:      threshold,
		})
	}
	sortItems(items)
	return items
}

func classifyStatus(evalTime, dueAt time.Time) findingsdata.ThresholdStatus {
	if evalTime.After(dueAt) {
		return findingsdata.StatusOverdue
	}
	if evalTime.Equal(dueAt) {
		return findingsdata.StatusDueNow
	}
	return findingsdata.StatusUpcoming
}

func sortItems(items findingsdata.ThresholdItems) {
	rank := func(s findingsdata.ThresholdStatus) int {
		switch s {
		case findingsdata.StatusOverdue:
			return 0
		case findingsdata.StatusDueNow:
			return 1
		default:
			return 2
		}
	}

	slices.SortFunc(items, func(a, b findingsdata.ThresholdItem) int {
		// Status rank is the primary key so all Overdue items sort
		// before all DueNow items, and DueNow before later. The
		// previous primary-by-DueAt order interleaved overdue rows
		// with sufficiently-old upcoming ones — operators reading
		// the list expected "what's blown the deadline" at the top
		// regardless of how long blown.
		return cmp.Or(
			cmp.Compare(rank(a.Status), rank(b.Status)),
			a.DueAt.Compare(b.DueAt),
			cmp.Compare(string(a.ControlID), string(b.ControlID)),
			cmp.Compare(string(a.AssetID), string(b.AssetID)),
			cmp.Compare(string(a.AssetType), string(b.AssetType)),
		)
	})
}
