package engine

import (
	"context"
	"slices"
	"testing"
	"time"

	stavecel "github.com/sufield/stave/internal/adapters/cel"
	"github.com/sufield/stave/internal/core/asset"
	policy "github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/internal/core/kernel"
	"github.com/sufield/stave/internal/core/ports"
	"github.com/sufield/stave/internal/core/predicate"
	"github.com/sufield/stave/internal/testutil"
)

// Inside its limit an asset has no finding yet. It still gets an upcoming
// signal, but only when the control could decide it.
func TestAssess_UpcomingSignalNeedsData(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	ctl := newTestControl("CTL.TEST.001").typed(policy.TypeUnsafeState).build()
	ctl.ScopeTags = []kernel.ScopeTag{"aws"}
	ctl.Params = policy.NewParams(map[string]any{"max_unsafe_duration": "480h"})
	testutil.AssertNoError(t, ctl.Prepare())
	ctl.UnsafePredicate = policy.UnsafePredicate{All: []policy.PredicateRule{leaf("properties.public", predicate.OpNe, false)}}

	bucket := func(id asset.ID, vendor kernel.Vendor, props map[string]any) asset.Asset {
		return asset.Asset{ID: id, Type: "aws_s3_bucket", Vendor: vendor, Properties: props}
	}
	a := newTestAssessor().withControls(ctl).build()
	a.clock = ports.FixedClock(base.Add(240 * time.Hour))
	a.predicateEval = stavecel.MustPredicateEval()
	a.exemptions = policy.NewExemptionConfig("", []policy.ExemptionRule{{Pattern: "exempt", Reason: "test"}})

	result, err := a.Assess(context.Background(), []asset.Snapshot{{CapturedAt: base, Assets: []asset.Asset{
		bucket("open", "aws", map[string]any{"public": true}),
		bucket("closed", "aws", map[string]any{"public": false}),
		bucket("unread", "aws", map[string]any{"name": "unread"}),
		bucket("exempt", "aws", map[string]any{"public": true}),
		bucket("other-vendor", "m365", map[string]any{"public": true}),
	}}})
	testutil.AssertNoError(t, err)

	var got []string
	for _, s := range result.RiskSignals {
		got = append(got, string(s.AssetID)+" "+string(s.Status))
	}
	if want := []string{"open UPCOMING"}; !slices.Equal(got, want) {
		t.Errorf("signals = %v, want %v", got, want)
	}
}

// Too few snapshots leave a duration control undecided, but the asset is known
// to be unsafe now, so the early warning stays until the due date.
func TestAssess_SignalWithShortCoverage(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	const limit = 480 * time.Hour
	at := func(h int, props map[string]any) asset.Snapshot {
		return asset.Snapshot{CapturedAt: base.Add(time.Duration(h) * time.Hour), Assets: []asset.Asset{
			{ID: "b", Type: "aws_s3_bucket", Vendor: "aws", Properties: props}}}
	}
	open, closed := map[string]any{"public": true}, map[string]any{"public": false}
	unread := map[string]any{"name": "b"}

	for name, tc := range map[string]struct {
		typ       policy.ControlType
		snaps     []asset.Snapshot
		evalAfter time.Duration
		want      []string
		undecided int
	}{
		"one snapshot":              {policy.TypeUnsafeDuration, []asset.Snapshot{at(0, open)}, 240 * time.Hour, []string{"UPCOMING"}, 1},
		"gap before the exposure":   {policy.TypeUnsafeDuration, []asset.Snapshot{at(0, closed), at(500, open)}, 510 * time.Hour, []string{"UPCOMING"}, 1},
		"due now":                   {policy.TypeUnsafeDuration, []asset.Snapshot{at(0, open)}, limit, []string{"DUE_NOW"}, 1},
		"due date passed":           {policy.TypeUnsafeDuration, []asset.Snapshot{at(0, open)}, limit + time.Hour, []string{"OVERDUE"}, 0},
		"field missing":             {policy.TypeUnsafeDuration, []asset.Snapshot{at(0, unread)}, 240 * time.Hour, nil, 1},
		"unsafe then field missing": {policy.TypeUnsafeDuration, []asset.Snapshot{at(0, open), at(24, unread)}, 240 * time.Hour, nil, 1},
		// Three answers at one instant: apply can't measure the duration.
		"due date passed, not confirmed": {policy.TypeUnsafeState, []asset.Snapshot{at(0, open), at(0, closed), at(0, open)}, limit + time.Hour, nil, 1},
		"not due, duration unknown":      {policy.TypeUnsafeState, []asset.Snapshot{at(0, open), at(0, closed), at(0, open)}, time.Hour, nil, 1},
	} {
		t.Run(name, func(t *testing.T) {
			ctl := newTestControl("CTL.TEST.001").typed(tc.typ).build()
			ctl.ApplicableAssetTypes = []kernel.AssetType{"aws_s3_bucket"}
			ctl.Params = policy.NewParams(map[string]any{"max_unsafe_duration": "480h"})
			testutil.AssertNoError(t, ctl.Prepare())
			ctl.UnsafePredicate = policy.UnsafePredicate{All: []policy.PredicateRule{leaf("properties.public", predicate.OpNe, false)}}
			a := newTestAssessor().withControls(ctl).build()
			a.clock = ports.FixedClock(base.Add(tc.evalAfter))
			a.predicateEval = stavecel.MustPredicateEval()

			result, err := a.Assess(context.Background(), tc.snaps)
			testutil.AssertNoError(t, err)
			var got []string
			for _, s := range result.RiskSignals {
				got = append(got, string(s.Status))
			}
			if !slices.Equal(got, tc.want) || len(result.IndeterminateFindings) != tc.undecided {
				t.Errorf("signals %v, undecided %d; want %v, %d", got, len(result.IndeterminateFindings), tc.want, tc.undecided)
			}
		})
	}
}
