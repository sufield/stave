package reporting

import (
	"slices"
	"strings"
	"time"

	"github.com/sufield/stave/internal/core/asset"
	"github.com/sufield/stave/internal/core/evaluation"
	"github.com/sufield/stave/internal/core/findings"
	"github.com/sufield/stave/internal/core/kernel"
	"github.com/sufield/stave/internal/core/report"
)

// noAssetListNote is shown when the current evaluation can't tell a fixed asset
// from a missing one.
const noAssetListNote = "the current evaluation doesn't list the assets it saw, so a resolved finding may be on an asset that is only missing; re-run stave apply with --include-atomic"

// oldChainNote is shown when a baseline saved by an older version doesn't say
// what a chain was made of.
const oldChainNote = "the baseline doesn't record which controls and assets its chains were made of, so a resolved chain may be undecided or not seen; save it again"

type classified struct {
	resolved, unchanged, notSeen, undecided []BaselineFinding
	note                                    string
}

// classify sorts the baseline findings that are gone from the current
// evaluation and those that are kept. One is resolved only when its assets are
// still there and no field is missing.
func classify(current *report.Assessment, gone, kept []BaselineFinding) classified {
	out := classified{resolved: []BaselineFinding{}, unchanged: []BaselineFinding{}, notSeen: []BaselineFinding{}, undecided: []BaselineFinding{}}
	now := newCurrentState(current)
	sortInto := func(list []BaselineFinding, isGone bool) {
		for i := range list {
			f := list[i]
			at, unseen := now.lastSeen(f)
			missing, undecided := now.missingFields(f)
			switch {
			case unseen:
				f.LastSeenAt = at
				out.notSeen = append(out.notSeen, f)
			case !isGone, f.FindingID == "" && now.failing[pair{f.ControlID, f.AssetID}]:
				out.unchanged = append(out.unchanged, f)
			case undecided:
				f.MissingFields = missing
				out.undecided = append(out.undecided, f)
			default:
				out.resolved = append(out.resolved, f)
			}
		}
	}
	sortInto(kept, false)
	sortInto(gone, true)
	slices.SortFunc(out.notSeen, compareBaselineFindings)
	slices.SortFunc(out.unchanged, compareBaselineFindings)

	var notes []string
	if !now.listed && len(out.resolved) > 0 {
		notes = append(notes, noAssetListNote)
	}
	if slices.ContainsFunc(out.resolved, func(f BaselineFinding) bool { return f.FindingID != "" && len(f.Controls) == 0 }) {
		notes = append(notes, oldChainNote)
	}
	out.note = strings.Join(notes, "; ")
	return out
}

type pair struct{ control, asset string }

// currentState indexes what an evaluation says about its assets.
type currentState struct {
	listed    bool // assets has every asset, not only the unseen ones of findings
	assets    map[asset.ID]evaluation.SeenAsset
	undecided map[pair][]string
	failing   map[pair]bool // not yet for longer than --max-unsafe
	unchecked map[kernel.ChainID][]findings.UncheckedChain
}

func newCurrentState(a *report.Assessment) currentState {
	s := currentState{
		listed: len(a.Assets) > 0, assets: seenAssets(a),
		undecided: map[pair][]string{}, failing: map[pair]bool{}, unchecked: map[kernel.ChainID][]findings.UncheckedChain{},
	}
	for i := range a.IndeterminateFindings {
		f := &a.IndeterminateFindings[i]
		if !f.PassesNow {
			s.undecided[pair{string(f.ControlID), string(f.AssetID)}] = f.MissingFields()
		}
	}
	for i := range a.RiskSignals {
		s.failing[pair{string(a.RiskSignals[i].ControlID), string(a.RiskSignals[i].AssetID)}] = true
	}
	for _, u := range a.UncheckedChains {
		s.unchecked[u.ChainID] = append(s.unchecked[u.ChainID], u)
	}
	return s
}

// seenAssets indexes the assets that a lists. One that doesn't list them still
// names the unseen assets of its findings.
func seenAssets(a *report.Assessment) map[asset.ID]evaluation.SeenAsset {
	out := map[asset.ID]evaluation.SeenAsset{}
	for i := range a.Findings {
		if f := &a.Findings[i]; !f.AssetLastSeenAt.IsZero() {
			out[f.AssetID] = evaluation.SeenAsset{AssetID: f.AssetID, LastSeenAt: f.AssetLastSeenAt, NotSeen: true}
		}
	}
	for i := range a.ChainFindings {
		for _, u := range a.ChainFindings[i].UnseenAssets {
			out[u.AssetID] = evaluation.SeenAsset{AssetID: u.AssetID, LastSeenAt: u.LastSeenAt, NotSeen: true}
		}
	}
	for _, s := range a.Assets {
		out[s.AssetID] = s
	}
	return out
}

// lastSeen reports whether an asset of f is missing now, and when it was last
// seen. For a chain it is the asset missing longest.
func (s currentState) lastSeen(f BaselineFinding) (at time.Time, unseen bool) {
	for _, was := range f.Assets {
		now, ok := s.assets[was.AssetID]
		switch {
		case ok && !now.NotSeen, !ok && !s.listed:
			continue
		case !ok:
			now = was
		}
		if !unseen || now.LastSeenAt.Before(at) {
			at = now.LastSeenAt
		}
		unseen = true
	}
	return at, unseen
}

// missingFields reports whether f is undecided, and the fields it lacks. The
// file doesn't say how many controls a chain needs, so one undecided control
// is enough to not call a chain resolved.
func (s currentState) missingFields(f BaselineFinding) (fields []string, undecided bool) {
	controls := f.Controls
	if f.FindingID == "" {
		controls = []string{f.ControlID}
	}
	for _, control := range controls {
		for _, a := range f.Assets {
			missing, ok := s.undecided[pair{control, string(a.AssetID)}]
			undecided = undecided || ok
			fields = append(fields, missing...)
		}
	}
	for _, u := range s.unchecked[kernel.ChainID(f.Chain)] {
		if slices.ContainsFunc(f.Assets, func(a evaluation.SeenAsset) bool { return string(a.AssetID) == u.ScopeID }) {
			undecided = true
			fields = append(fields, u.MissingFields...)
		}
	}
	slices.Sort(fields)
	return slices.Compact(fields), undecided
}

// FindingsOf returns the findings of an evaluation, each with the assets and
// controls that a later comparison needs.
func FindingsOf(a *report.Assessment) []BaselineFinding {
	out := FindingsFromEntries(a.BaselineEntries())
	assets := seenAssets(a)
	chains := map[string]*findings.CompoundFinding{}
	for i := range a.ChainFindings {
		chains[string(a.ChainFindings[i].FindingID)] = &a.ChainFindings[i]
	}
	for i := range out {
		if c := chains[out[i].FindingID]; c != nil {
			out[i].Assets = nil
			for _, id := range c.AllAssets() {
				out[i].Assets = append(out[i].Assets, evaluation.SeenAsset{AssetID: id})
			}
			for _, id := range c.ControlsFailing {
				out[i].Controls = append(out[i].Controls, string(id))
			}
		}
		for j, was := range out[i].Assets {
			if seen, ok := assets[was.AssetID]; ok {
				out[i].Assets[j] = seen
			}
		}
	}
	return out
}

// FindingsFromEntries converts baseline entries.
func FindingsFromEntries(entries []evaluation.BaselineEntry) []BaselineFinding {
	out := make([]BaselineFinding, len(entries))
	for i := range entries {
		e := &entries[i]
		out[i] = BaselineFinding{
			ControlID:        string(e.ControlID),
			ControlName:      e.ControlName,
			AssetID:          string(e.AssetID),
			AssetType:        string(e.AssetType),
			FindingID:        string(e.FindingID),
			Chain:            string(e.ChainID),
			ChainDescription: e.ChainDescription,
			Assets:           e.Assets,
		}
		if len(e.Assets) == 0 && e.AssetID != "" {
			out[i].Assets = []evaluation.SeenAsset{{AssetID: e.AssetID}}
		}
		for _, id := range e.ControlsFailing {
			out[i].Controls = append(out[i].Controls, string(id))
		}
	}
	return out
}
