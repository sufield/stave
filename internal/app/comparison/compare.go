package comparison

import (
	"fmt"
	"maps"
	"slices"
	"time"

	contractvalidator "github.com/sufield/stave/internal/contracts/validator"
	"github.com/sufield/stave/internal/core/asset"
	"github.com/sufield/stave/internal/core/evaluation"
	"github.com/sufield/stave/internal/core/evaluation/risk"
	"github.com/sufield/stave/internal/core/findings"
	"github.com/sufield/stave/internal/core/kernel"
	"github.com/sufield/stave/internal/core/predicate"
	"github.com/sufield/stave/internal/core/report"
	staveversion "github.com/sufield/stave/internal/version"
)

// SnapshotCount encapsulates a count of snapshots evaluated during comparison comparisons.
type SnapshotCount int

// Int returns the raw integer count value.
func (c SnapshotCount) Int() int {
	return int(c)
}

// CompareRequest defines the inputs for a baseline/target comparison.
type CompareRequest struct {
	Baseline *evaluation.ComplianceReport
	Target   *evaluation.ComplianceReport
	// Unseen are the assets that the newest target snapshot doesn't show, and
	// when each was last seen.
	Unseen            map[asset.ID]time.Time
	BaselineSnapshots SnapshotCount
	TargetSnapshots   SnapshotCount
	SLAThreshold      time.Duration
	EvalTime          time.Time
	Sanitizer         kernel.Sanitizer
}

// CompareResult holds the comparison outcome.
type CompareResult struct {
	Comparison *report.Comparison
}

// HasRegressions reports whether a finding or chain appeared.
func (cr CompareResult) HasRegressions() bool {
	a := cr.Comparison
	return a.HasRegressions() || len(a.NewChains) > 0
}

// HasViolations reports whether a finding or chain remains or appeared.
func (cr CompareResult) HasViolations() bool {
	a := cr.Comparison
	return cr.HasRegressions() || a.HasViolations() || len(a.OpenChains) > 0
}

// HasUnproven reports whether a finding or chain was not seen or is undecided.
func (cr CompareResult) HasUnproven() bool {
	a := cr.Comparison
	return len(a.NotSeen)+len(a.Undecided)+len(a.NotSeenChains)+len(a.UndecidedChains) > 0
}

// Compare runs a baseline/target finding comparison and produces an
// comparison report, as `stave diff BEFORE AFTER` prints it. A finding is
// remediated only when the target shows its asset and the control passes.
func Compare(req CompareRequest) (CompareResult, error) {
	diff := evaluation.CompareVerificationFindings(req.Baseline.Findings, req.Target.Findings)
	now := newTargetState(req.Target)
	entry := func(f *evaluation.Finding) report.ComparisonEntry { return findingToEntry(req.Sanitizer, f) }

	out := report.ComparisonRequest{
		Run: report.ComparisonRunInfo{
			ToolVersion:     staveversion.String,
			Offline:         true,
			EvalTime:        req.EvalTime,
			SLAThreshold:    req.SLAThreshold,
			BeforeSnapshots: req.BaselineSnapshots.Int(),
			AfterSnapshots:  req.TargetSnapshots.Int(),
		},
		Regressions: findingsToEntries(req.Sanitizer, diff.Introduced),
	}
	before := slices.Concat(diff.Remaining, diff.Resolved)
	evaluation.SortFindings(before)
	for i := range before {
		f := &before[i]
		e, pair := entry(f), f.ToFailingControl()
		missing, undecided := now.undecided[pair]
		switch at, unseen := req.Unseen[f.AssetID]; {
		case unseen:
			e.LastSeenAt = at
			out.NotSeen = append(out.NotSeen, e)
		case now.failing[pair]:
			out.Open = append(out.Open, e)
		case !undecided && now.passed[pair]:
			out.Remediated = append(out.Remediated, e)
		default:
			e.MissingFields, e.Reason = maskMissing(req.Sanitizer, missing), now.reasons[pair]
			out.Undecided = append(out.Undecided, e)
		}
	}
	compareChains(&req, now, &out)
	out.Summary = report.ComparisonSummary{
		PreviousViolations: len(req.Baseline.Findings),
		CurrentViolations:  len(req.Target.Findings),
		Remediated:         len(out.Remediated),
		Open:               len(out.Open),
		Regressions:        len(out.Regressions),
		NotSeen:            len(out.NotSeen),
		Undecided:          len(out.Undecided),
	}

	v := report.NewComparison(out)
	if err := contractvalidator.ValidateComparison(v); err != nil {
		return CompareResult{}, fmt.Errorf("validate comparison: %w", err)
	}
	return CompareResult{Comparison: v}, nil
}

// targetState is what the target says about each control on each asset.
type targetState struct {
	// failing also has controls that fail, but not yet for too long, and
	// markers.
	failing   map[risk.FailingControl]bool
	undecided map[risk.FailingControl][]string // the missing fields
	passed    map[risk.FailingControl]bool
	reasons   map[risk.FailingControl]string // why a check with no missing field is undecided
}

func newTargetState(r *evaluation.ComplianceReport) targetState {
	passed, undecided := r.CollectVerdicts()
	s := targetState{failing: map[risk.FailingControl]bool{}, undecided: undecided, passed: map[risk.FailingControl]bool{}, reasons: map[risk.FailingControl]string{}}
	for _, p := range passed {
		s.passed[p] = true
	}
	for _, list := range [][]evaluation.Finding{r.Findings, r.MarkerFindings} {
		for i := range list {
			s.failing[list[i].ToFailingControl()] = true
		}
	}
	for i := range r.RiskSignals {
		s.failing[risk.FailingControl{ControlID: r.RiskSignals[i].ControlID, AssetID: r.RiskSignals[i].AssetID}] = true
	}
	for i := range r.IndeterminateFindings {
		if f := &r.IndeterminateFindings[i]; f.PassesNow {
			delete(undecided, f.ToFailingControl())
			s.passed[f.ToFailingControl()] = true
		} else {
			s.reasons[f.ToFailingControl()] = f.InconclusiveReason
		}
	}
	return s
}

// compareChains sorts the chains of both reports into the lists of out. A
// chain's finding ID is stable for the same chain on the same assets.
func compareChains(req *CompareRequest, now targetState, out *report.ComparisonRequest) {
	open := chainsByID(req.Target.ChainFindings)
	before := chainsByID(req.Baseline.ChainFindings)
	for _, id := range slices.Sorted(maps.Keys(open)) {
		if before[id] == nil {
			out.NewChains = append(out.NewChains, chainToEntry(req.Sanitizer, open[id], req.Unseen))
		}
	}
	for _, id := range slices.Sorted(maps.Keys(before)) {
		c := before[id]
		stillOpen := open[id] != nil
		if !stillOpen && now.closed(c) {
			out.ClosedChains = append(out.ClosedChains, chainToEntry(req.Sanitizer, c, nil))
			continue
		}
		entry := chainToEntry(req.Sanitizer, c, req.Unseen)
		switch {
		case len(entry.UnseenAssets) > 0:
			out.NotSeenChains = append(out.NotSeenChains, entry)
		case stillOpen:
			out.OpenChains = append(out.OpenChains, entry)
		default:
			for _, u := range req.Target.UncheckedChains {
				if u.ChainID == c.ChainID && u.ScopeID == "" {
					entry.MissingFields = maskMissing(req.Sanitizer, u.MissingFields)
				}
			}
			out.UndecidedChains = append(out.UndecidedChains, entry)
		}
	}
}

// closed reports whether so many of the chain's controls pass that it can't
// be complete: a required one, or enough to stay below its threshold.
func (s targetState) closed(c *findings.CompoundFinding) bool {
	required := slices.Concat(c.RequiredFixes, c.RequiredFacts)
	maybe := 0
	for _, control := range slices.Concat(c.ControlsFailing, c.MissingSafeguards) {
		if s.holds(control, c.AllAssets(), slices.Contains(c.ControlsFailing, control)) {
			if slices.Contains(required, control) {
				return true
			}
			continue
		}
		maybe++
	}
	return maybe < c.EscalationThreshold
}

// holds reports whether control passes on every one of assets it was checked
// on. One that failed before must have been checked.
func (s targetState) holds(control kernel.ControlID, assets []asset.ID, failed bool) bool {
	checked := false
	for _, id := range assets {
		pair := risk.FailingControl{ControlID: control, AssetID: id}
		if _, undecided := s.undecided[pair]; undecided || s.failing[pair] {
			return false
		}
		checked = checked || s.passed[pair]
	}
	return checked || !failed
}

func chainsByID(chains []findings.CompoundFinding) map[kernel.FindingID]*findings.CompoundFinding {
	out := make(map[kernel.FindingID]*findings.CompoundFinding, len(chains))
	for i := range chains {
		out[chains[i].FindingID] = &chains[i]
	}
	return out
}

func chainToEntry(san kernel.Sanitizer, c *findings.CompoundFinding, unseen map[asset.ID]time.Time) report.ComparisonChainEntry {
	marked := *c
	marked.MarkUnseen(unseen)
	e := report.ComparisonChainEntry{FindingID: c.FindingID, Chain: c.ChainID, AssetID: c.AssetID, ControlsFailing: c.ControlsFailing, UnseenAssets: marked.UnseenAssets}
	if san == nil {
		return e
	}
	e.FindingID = kernel.FindingID(san.ID(string(e.FindingID))) // a hash of the asset ID
	if e.AssetID != "" {
		e.AssetID = asset.ID(san.ID(string(e.AssetID)))
	}
	for i := range e.UnseenAssets {
		e.UnseenAssets[i].AssetID = asset.ID(san.ID(string(e.UnseenAssets[i].AssetID)))
	}
	return e
}

func maskMissing(san kernel.Sanitizer, fields []string) []string {
	if san == nil {
		return fields
	}
	return predicate.MaskAssets(fields, san.ID)
}

// ComparisonEntries is a domain collection of report.ComparisonEntry items with query methods.
type ComparisonEntries []report.ComparisonEntry

// findingsToEntries transforms domain findings into comparison entries,
// applying sanitization if configured.
func findingsToEntries(san kernel.Sanitizer, findings []evaluation.Finding) ComparisonEntries {
	if len(findings) == 0 {
		return nil
	}
	entries := make(ComparisonEntries, 0, len(findings))
	for i := range findings {
		entries = append(entries, findingToEntry(san, &findings[i]))
	}
	return entries
}

func findingToEntry(san kernel.Sanitizer, f *evaluation.Finding) report.ComparisonEntry {
	assetID := f.AssetID
	if san != nil {
		assetID = asset.ID(san.ID(string(assetID)))
	}
	return report.ComparisonEntry{
		ControlID:   f.ControlID,
		ControlName: f.ControlName,
		AssetID:     assetID,
		AssetType:   f.AssetType,
	}
}
