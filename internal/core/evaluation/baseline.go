package evaluation

import (
	"cmp"
	"fmt"
	"slices"
	"time"

	"github.com/sufield/stave/internal/core/asset"
	"github.com/sufield/stave/internal/core/findings"
	"github.com/sufield/stave/internal/core/kernel"
)

// BaselineEntry represents a single finding captured in a baseline snapshot.
// A single-control finding is identified by control + asset; a compound
// (chain) finding by its FindingID, with ChainID for display.
type BaselineEntry struct {
	ControlID   kernel.ControlID `json:"control_id,omitempty"`
	ControlName string           `json:"control_name,omitempty"`
	AssetID     asset.ID         `json:"asset_id"`
	AssetType   kernel.AssetType `json:"asset_type,omitempty"`
	FindingID   kernel.FindingID `json:"finding_id,omitempty"`
	ChainID     kernel.ChainID   `json:"chain,omitempty"`
	// Assets are those the finding is about, and ControlsFailing the controls
	// of a chain, so that a later check can tell whether it was fixed.
	Assets          []SeenAsset        `json:"assets,omitempty"`
	ControlsFailing []kernel.ControlID `json:"controls_failing,omitempty"`
	// ChainDescription is for display only; a baseline file doesn't keep it.
	ChainDescription string `json:"-"`
}

// BaselineEntryKey is a composite key for baseline entry comparison and deduplication.
type BaselineEntryKey struct {
	ControlID kernel.ControlID
	AssetID   asset.ID
	FindingID kernel.FindingID
}

// Key returns a typed composite key for comparison and deduplication.
func (e BaselineEntry) Key() BaselineEntryKey {
	if e.FindingID != "" {
		return BaselineEntryKey{FindingID: e.FindingID}
	}
	return BaselineEntryKey{ControlID: e.ControlID, AssetID: e.AssetID}
}

// IsCompound reports whether the entry records a compound (chain) finding.
func (e BaselineEntry) IsCompound() bool { return e.FindingID != "" }

// OldBaselineNote explains why compound findings count as new against a
// baseline saved before baselines recorded them. Empty when the baseline
// records compound findings or none are new.
func OldBaselineNote(recordsCompound bool, newCompound int) string {
	if recordsCompound || newCompound == 0 {
		return ""
	}
	return fmt.Sprintf("the baseline predates compound findings, so %d compound finding(s) count as new; re-save it from a stave apply --include-atomic run", newCompound)
}

// Baseline represents the persistent state of known/accepted violations.
type Baseline struct {
	SchemaVersion    kernel.Schema     `json:"schema_version"`
	Kind             kernel.OutputKind `json:"kind"`
	CreatedAt        time.Time         `json:"created_at"`
	SourceEvaluation string            `json:"source_evaluation"`
	Findings         []BaselineEntry   `json:"findings"`
	// RecordsCompoundFindings is true for baselines that record compound
	// findings. Older baselines lack it, so their compound findings were
	// never recorded and count as new (see OldBaselineNote).
	RecordsCompoundFindings bool `json:"records_compound_findings,omitempty"`
	// ChainRules are the rules of the chains in Findings. Older baselines lack
	// them.
	ChainRules []findings.ChainRule `json:"chain_rules,omitempty"`
}

// ValidateKind reports an error if the baseline's Kind discriminator
// does not match the expected value. Same rationale as
// Assessment.ValidateKind: keep the discriminator-protection rule on
// the type that owns the field so loaders stop reproducing the
// (Kind != expected) probe.
func (b *Baseline) ValidateKind(expected kernel.OutputKind, source string) error {
	if b == nil {
		return fmt.Errorf("invalid baseline in %q: baseline is nil", source)
	}
	if b.Kind != expected {
		return fmt.Errorf("invalid baseline kind in %q: got %q, expected %q",
			source, b.Kind, expected)
	}
	return nil
}

// BaselineComparisonSummary provides aggregate counts for a baseline check.
type BaselineComparisonSummary struct {
	BaselineFindings int `json:"baseline_findings"`
	CurrentFindings  int `json:"current_findings"`
	NewFindings      int `json:"new_findings"`
	ResolvedFindings int `json:"resolved_findings"`
}

// BaselineComparison represents the result of checking current findings against a baseline.
type BaselineComparison struct {
	SchemaVersion     kernel.Schema             `json:"schema_version"`
	Kind              kernel.OutputKind         `json:"kind"`
	CheckedAt         time.Time                 `json:"checked_at"`
	BaselineFile      FilePath                  `json:"baseline_file"`
	Evaluation        FilePath                  `json:"evaluation"`
	ComplianceSummary BaselineComparisonSummary `json:"summary"`
	New               []BaselineEntry           `json:"new"`
	Resolved          []BaselineEntry           `json:"resolved"`
}

// BaselineComparisonResult holds the diff output between two sets of entries.
type BaselineComparisonResult struct {
	New      []BaselineEntry
	Resolved []BaselineEntry
}

// BaselineEntryFromFinding converts a detailed Finding into a simplified BaselineEntry.
func BaselineEntryFromFinding(f *Finding) BaselineEntry {
	return BaselineEntry{
		ControlID:   f.ControlID,
		ControlName: f.ControlName,
		AssetID:     f.AssetID,
		AssetType:   f.AssetType,
	}
}

// CompareBaseline compares baseline and current entries, identifying introduced (new)
// and resolved (removed) violations. Returns a 2-way diff (New, Resolved) using
// typed kernel IDs. This is the domain-level comparison for the baseline artifact
// path (stave ci baseline save/check). The reporting layer has a separate 3-way diff
// (reporting.compareFindings) that adds an unchanged bucket for CI display.
func CompareBaseline(baseEntries, curEntries []BaselineEntry) BaselineComparisonResult {
	// Pre-allocate maps for lookups to ensure O(N+M) complexity
	baseMap := make(map[BaselineEntryKey]BaselineEntry, len(baseEntries))
	for i := range baseEntries {
		baseMap[baseEntries[i].Key()] = baseEntries[i]
	}

	curMap := make(map[BaselineEntryKey]BaselineEntry, len(curEntries))
	for i := range curEntries {
		curMap[curEntries[i].Key()] = curEntries[i]
	}

	newFindings := make([]BaselineEntry, 0)
	resolvedFindings := make([]BaselineEntry, 0)

	// Find items in current that are not in base (New)
	for key := range curMap {
		if _, exists := baseMap[key]; !exists {
			newFindings = append(newFindings, curMap[key])
		}
	}

	// Find items in base that are not in current (Resolved)
	for key := range baseMap {
		if _, exists := curMap[key]; !exists {
			resolvedFindings = append(resolvedFindings, baseMap[key])
		}
	}

	SortBaselineEntries(newFindings)
	SortBaselineEntries(resolvedFindings)

	return BaselineComparisonResult{
		New:      newFindings,
		Resolved: resolvedFindings,
	}
}

// SortBaselineEntries sorts entries deterministically by ControlID, AssetID,
// then FindingID (compound entries have no ControlID, so they sort first).
func SortBaselineEntries(entries []BaselineEntry) {
	slices.SortFunc(entries, func(a, b BaselineEntry) int {
		return cmp.Or(
			cmp.Compare(a.ControlID, b.ControlID),
			cmp.Compare(a.AssetID, b.AssetID),
			cmp.Compare(a.FindingID, b.FindingID),
		)
	})
}
