package reporting

import (
	"fmt"
	"slices"
	"time"

	"github.com/sufield/stave/internal/core/asset"
	"github.com/sufield/stave/internal/core/evaluation"
	"github.com/sufield/stave/internal/core/evaluation/remediation"
	"github.com/sufield/stave/internal/core/findings"
	"github.com/sufield/stave/internal/core/kernel"
	"github.com/sufield/stave/internal/core/report"
)

// noAssetListNote is shown when the current evaluation can't tell a fixed asset
// from a missing one.
const noAssetListNote = "the current evaluation doesn't list the assets it saw, so a resolved finding may be on an asset that is only missing; re-run stave apply with --include-atomic"

// Why a chain that is gone may not be fixed.
const (
	reasonNoRule   = "its controls still fail, and the file doesn't say when the chain fires, because it is from an older Stave; run stave apply again and save the result, and the next comparison is exact"
	reasonNoRecord = "the baseline doesn't say which controls the chain was made of, because it is from an older Stave; run stave apply again and save the result, and the next comparison is exact"
	reasonNotYet   = "its controls still fail, but not yet for longer than --max-unsafe"
	reasonNoRules  = "its controls still fail, and the current evaluation doesn't list the rules of its chains; re-run stave apply with --include-atomic"
	reasonNotRun   = "a control that it needs was not in the current run: %s. Run stave apply again with it"
	reasonChanged  = "its controls still fail, but its rule changed or no longer exists"
)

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
				if f.Reason = now.whyNotFixed(f); f.Reason != "" {
					out.undecided = append(out.undecided, f)
				} else {
					out.resolved = append(out.resolved, f)
				}
			}
		}
	}
	sortInto(kept, false)
	sortInto(gone, true)
	slices.SortFunc(out.notSeen, compareBaselineFindings)
	slices.SortFunc(out.unchanged, compareBaselineFindings)

	if !now.listed && len(out.resolved) > 0 {
		out.note = noAssetListNote
	}
	return out
}

type pair struct{ control, asset string }

// currentState indexes what an evaluation says about its assets.
type currentState struct {
	listed    bool // assets has every asset, not only the unseen ones of findings
	assets    map[asset.ID]evaluation.SeenAsset
	undecided map[pair][]string
	failing   map[pair]bool // not yet for longer than --max-unsafe
	violating map[pair]bool // findings and markers
	unchecked map[kernel.ChainID][]findings.UncheckedChain
	rules     []findings.ChainRule
	scope     *evaluation.Scope
}

func newCurrentState(a *report.Assessment) currentState {
	s := currentState{
		listed: len(a.Assets) > 0, assets: seenAssets(a),
		rules: a.ChainRules, scope: a.Scope, undecided: map[pair][]string{}, failing: map[pair]bool{}, violating: map[pair]bool{}, unchecked: map[kernel.ChainID][]findings.UncheckedChain{},
	}
	for i := range a.IndeterminateFindings {
		f := &a.IndeterminateFindings[i]
		if !f.PassesNow {
			s.undecided[pair{string(f.ControlID), string(f.AssetID)}] = f.MissingFields()
		}
	}
	for _, list := range [][]remediation.Finding{a.Findings, a.MarkerFindings} {
		for i := range list {
			s.violating[pair{string(list[i].ControlID), string(list[i].AssetID)}] = true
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
		// Without a scope ID, the field that links the resources is missing. That
		// concerns f only if its controls don't pass: a chain needs at least two.
		if u.ScopeID == "" && s.notPassing(f, u.ControlsUndecided) >= 2 {
			undecided = true
			fields = append(fields, u.MissingFields...)
		}
		if slices.ContainsFunc(f.Assets, func(a evaluation.SeenAsset) bool { return string(a.AssetID) == u.ScopeID }) {
			undecided = true
			fields = append(fields, u.MissingFields...)
		}
	}
	slices.Sort(fields)
	return slices.Compact(fields), undecided
}

// notPassing counts the controls of a chain that still fail, or are undecided,
// on one of its assets. A file doesn't list undecided markers, only the chain
// that lacks them, so undecided has those.
func (s currentState) notPassing(f BaselineFinding, undecided []kernel.ControlID) int {
	n := 0
	for _, control := range f.Controls {
		if slices.Contains(undecided, kernel.ControlID(control)) || slices.ContainsFunc(f.Assets, func(a evaluation.SeenAsset) bool {
			p := pair{control, string(a.AssetID)}
			_, undecided := s.undecided[p]
			return undecided || s.failing[p] || s.violating[p]
		}) {
			n++
		}
	}
	return n
}

// leftOut reports whether the current run left out a control of f. Without a list
// of what it left out, it may have been any.
func (s currentState) leftOut(f BaselineFinding) bool {
	if s.scope == nil || s.scope.ControlsNotRun == 0 {
		return false
	}
	return len(s.scope.NotRun) == 0 || slices.Contains(s.scope.NotRun, kernel.ControlID(f.ControlID)) ||
		slices.ContainsFunc(f.Controls, func(c string) bool { return slices.Contains(s.scope.NotRun, kernel.ControlID(c)) })
}

// whyNotFixed returns why a finding that is gone may not be fixed, or "" if it
// is. All its assets are seen and none of its controls is undecided.
func (s currentState) whyNotFixed(f BaselineFinding) string {
	switch {
	case s.leftOut(f):
		return fmt.Sprintf(reasonNotRun, s.scope)
	case f.FindingID == "":
		return ""
	case len(f.Controls) == 0:
		return reasonNoRecord
	}
	failing := func(in ...map[pair]bool) (controls []kernel.ControlID) {
		for _, control := range f.Controls {
			if slices.ContainsFunc(f.Assets, func(a evaluation.SeenAsset) bool {
				return slices.ContainsFunc(in, func(m map[pair]bool) bool { return m[pair{control, string(a.AssetID)}] })
			}) {
				controls = append(controls, kernel.ControlID(control))
			}
		}
		return controls
	}
	if f.Rule == nil {
		if len(failing(s.violating, s.failing)) >= min(2, len(f.Controls)) {
			return reasonNoRule
		}
		return ""
	}
	met := func(controls []kernel.ControlID) bool {
		return len(controls) >= f.Rule.EscalationThreshold &&
			!slices.ContainsFunc(f.Rule.RequiredControls, func(id kernel.ControlID) bool { return !slices.Contains(controls, id) })
	}
	now := findings.FindChainRule(s.rules, kernel.ChainID(f.Chain))
	switch {
	case !met(failing(s.violating, s.failing)):
		return ""
	case !met(failing(s.violating)):
		return reasonNotYet
	case now != nil && now.Same(f.Rule):
		return "" // its resources no longer belong together
	case !s.listed:
		return reasonNoRules
	}
	return reasonChanged
}

// followRenames gives the chains of an older result the ID that they have in
// the current evaluation.
func followRenames(older []BaselineFinding, current *report.Assessment) {
	renamed := current.RenamedChains()
	for i := range older {
		f := &older[i]
		if c := renamed[report.ChainOnAsset{Chain: kernel.ChainID(f.Chain), Asset: asset.ID(f.AssetID)}]; c != nil {
			f.Chain, f.FindingID = string(c.ChainID), string(c.FindingID)
		}
	}
}

// Unproven counts the baseline entries that are neither open nor fixed in the
// current evaluation, as BaselineCheck sorts them: those with an asset that is
// missing from the newest snapshot of its collector, and the undecided chains.
// The caller has given renamed chains their current ID.
func Unproven(current *report.Assessment, baseline *evaluation.Baseline) (notSeen, undecidedChains int) {
	_, gone, kept := compareFindings(FindingsFromEntries(baseline.Findings, baseline.ChainRules), FindingsOf(current))
	c := classify(current, gone, kept)
	for i := range c.undecided {
		if c.undecided[i].Chain != "" {
			undecidedChains++
		}
	}
	return len(c.notSeen), undecidedChains
}

// FindingsOf returns the findings of an evaluation, each with the assets and
// controls that a later comparison needs.
func FindingsOf(a *report.Assessment) []BaselineFinding {
	out := FindingsFromEntries(a.BaselineEntries(), a.ChainRules)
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

// FindingsFromEntries converts baseline entries. rules are those of their
// chains.
func FindingsFromEntries(entries []evaluation.BaselineEntry, rules []findings.ChainRule) []BaselineFinding {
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
			Rule:             findings.FindChainRule(rules, e.ChainID),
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
