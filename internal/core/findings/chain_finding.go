// Package findings defines the data shapes the chain engine + risk
// engine produce and consumers (report.Assessment fields, DTOs,
// renderers) consume. Originally these types lived in
// internal/core/evaluation/risk; they were relocated here during
// the chain-engine untangle (may8.md sequence) so that:
//   - report/ stops importing risk/ (the original entanglement)
//   - the risk → report → evaluation → risk cycle is structurally
//     impossible (this package is a leaf — kernel/asset/controldef only)
//   - risk/ retains source-level compat through transitional aliases
//     while consumers migrate one at a time to the findings/ name
//
// The aliases in risk/ are scaffolding for the rolling migration;
// they will be deleted after every consumer rewrites risk.X → findings.X.
package findings

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/sufield/stave/internal/core/asset"
	policy "github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/internal/core/kernel"
)

// CompoundFinding represents a chain-detected compound risk — multiple
// co-failing controls that together create a risk greater than their sum.
//
// AssetID is one representative contributing asset (deterministic — the
// lowest asset.ID under string sort among the assets that fed the
// chain). When the chain uses ScopeField, multiple distinct assets may
// have contributed; ScopeID carries the shared scope value, ScopeField
// records which property path produced it, and ContributingAssets lists
// every asset.ID that fed the chain. When ScopeField is empty (default),
// ScopeID is empty and ContributingAssets contains the single asset
// whose failures triggered the chain — preserving the legacy shape.
//
// Moved from internal/core/evaluation/risk/chain_engine.go during the
// chain-engine untangle (may8.md sequence) so report/ stops importing
// risk/.
type CompoundFinding struct {
	FindingID          kernel.FindingID `json:"finding_id"`
	ChainID            kernel.ChainID   `json:"chain"`
	AssetID            asset.ID         `json:"asset_id,omitempty"`
	ScopeID            string           `json:"scope_id,omitempty"`
	ScopeField         string           `json:"scope_field,omitempty"`
	ContributingAssets []asset.ID       `json:"contributing_assets,omitempty"`
	// UnseenAssets are the contributing assets that are missing from the
	// newest snapshot.
	UnseenAssets          []UnseenAsset        `json:"unseen_assets,omitempty"`
	Description           string               `json:"description,omitempty"`
	ControlsFailing       []kernel.ControlID   `json:"controls_failing"`
	MissingSafeguards     []kernel.ControlID   `json:"missing_safeguards,omitempty"`
	Severity              policy.Severity      `json:"severity"`
	Narrative             string               `json:"narrative"`
	AttackStages          []kernel.AttackStage `json:"attack_stages,omitempty"`
	Confidence            string               `json:"confidence,omitempty"`
	CompensatingNote      string               `json:"compensating_note,omitempty"`
	DependencyDiagnostics []string             `json:"dependency_diagnostics,omitempty"`

	// DegradedEdge marks graph-sourced findings that reference expired
	// or dormant assets — the underlying trust relationship may not
	// be exploitable.
	DegradedEdge       bool   `json:"degraded_edge,omitempty"`
	DegradedEdgeReason string `json:"degraded_edge_reason,omitempty"`

	// EscalationThreshold is the chain's threshold, for FixesNeeded.
	// Serialized for the assessment cache; reports leave it out.
	EscalationThreshold int `json:"escalation_threshold,omitempty"`
	// RequiredFixes and RequiredFacts are the chain's required controls, for
	// FixGuidance: those that can be fixed, and the markers, which record a
	// fact. Serialized for the same reason as EscalationThreshold.
	RequiredFixes []kernel.ControlID `json:"required_fixes,omitempty"`
	RequiredFacts []kernel.ControlID `json:"required_facts,omitempty"`

	// Assets is every asset whose failure fed the chain, whatever its
	// scope. Not serialized: it only matches the chain to its findings.
	Assets []asset.ID `json:"-"`
}

// UnseenAsset is an asset that is missing from the newest snapshot.
type UnseenAsset struct {
	AssetID    asset.ID  `json:"asset_id"`
	LastSeenAt time.Time `json:"last_seen_at"`
}

// MarkUnseen records which of the chain's assets are in unseen.
func (c *CompoundFinding) MarkUnseen(unseen map[asset.ID]time.Time) {
	c.UnseenAssets = nil
	for _, id := range c.AllAssets() {
		if at, ok := unseen[id]; ok {
			c.UnseenAssets = append(c.UnseenAssets, UnseenAsset{AssetID: id, LastSeenAt: at})
		}
	}
}

// AllAssets lists every asset that fed the chain, sorted.
func (c *CompoundFinding) AllAssets() []asset.ID {
	ids := slices.Concat(c.Assets, c.ContributingAssets)
	if len(ids) == 0 && c.AssetID != "" {
		ids = []asset.ID{c.AssetID}
	}
	slices.Sort(ids)
	return slices.Compact(ids)
}

// SeverityLabel returns the canonical lowercase severity string
// for the chain finding (e.g. "critical"). Mirrors the shape on
// Finding so renderers can ask either type for its label without
// knowing which variant is in hand.
func (c *CompoundFinding) SeverityLabel() string {
	if c == nil {
		return ""
	}
	return c.Severity.String()
}

// HasControlsFailing reports whether any failing controls are attached to the chain.
func (c *CompoundFinding) HasControlsFailing() bool {
	return c != nil && len(c.ControlsFailing) > 0
}

// FixesNeeded is how many failing controls must be fixed for the chain to
// drop below its threshold: all of them when the threshold is unknown.
func (c *CompoundFinding) FixesNeeded() int {
	return min(len(c.ControlsFailing), len(c.ControlsFailing)-c.EscalationThreshold+1)
}

// FixGuidance says which controls to fix so that the chain no longer fires,
// e.g. "any of: A, B" or "any of: R, or at least 2 of: A, B". Fixing one
// required control is enough. A required marker is left out: it is a fact.
func (c *CompoundFinding) FixGuidance() string {
	n := c.FixesNeeded()
	others := slices.DeleteFunc(slices.Clone(c.ControlsFailing), func(id kernel.ControlID) bool {
		return slices.Contains(c.RequiredFacts, id)
	})
	if len(others) < n { // the facts alone reach the threshold
		others = c.ControlsFailing
	}
	if n <= 1 {
		return "any of: " + joinIDs(others)
	}
	if len(c.RequiredFixes) == 0 {
		return fmt.Sprintf("at least %d of: %s", n, joinIDs(others))
	}
	guidance := "any of: " + joinIDs(c.RequiredFixes)
	others = slices.DeleteFunc(slices.Clone(others), func(id kernel.ControlID) bool { return slices.Contains(c.RequiredFixes, id) })
	if len(others) >= n {
		guidance += fmt.Sprintf(", or at least %d of: %s", n, joinIDs(others))
	}
	return guidance
}

func joinIDs(ids []kernel.ControlID) string {
	s := make([]string, len(ids))
	for i, id := range ids {
		s[i] = string(id)
	}
	return strings.Join(s, ", ")
}

// HasContributingAssets reports whether multiple assets contributed to this chain.
func (c *CompoundFinding) HasContributingAssets() bool {
	return c != nil && len(c.ContributingAssets) > 0
}

// IsSingleAssetChain reports whether this chain is scoped to one asset
// (no multi-asset contributing set, but a known asset ID).
func (c *CompoundFinding) IsSingleAssetChain() bool {
	return c != nil && !c.HasContributingAssets() && c.AssetID != ""
}

// HasMissingSafeguards reports whether any missing safeguards are identified.
func (c *CompoundFinding) HasMissingSafeguards() bool {
	return c != nil && len(c.MissingSafeguards) > 0
}

// HasAttackStages reports whether attack stages are mapped for this compound chain.
func (c *CompoundFinding) HasAttackStages() bool {
	return c != nil && len(c.AttackStages) > 0
}

// HasDescription reports whether a narrative description is present.
func (c *CompoundFinding) HasDescription() bool {
	return c != nil && c.Description != ""
}

// ChainSuggestion is a candidate chain definition inferred from
// unchained high-severity controls that co-fail on the same asset(s).
type ChainSuggestion struct {
	ControlIDs []kernel.ControlID `json:"control_ids"`
	AssetIDs   []asset.ID         `json:"asset_ids"`
	Reason     string             `json:"reason"`
	MaxSev     policy.Severity    `json:"max_severity"`
}

// StableChainFindingID computes a deterministic fingerprint for a chain finding.
// Same inputs always produce the same ID, enabling cross-run chain correlation.
func StableChainFindingID(chainID kernel.ChainID, astID asset.ID, scopeID string) kernel.FindingID {
	h := sha256.New()
	h.Write([]byte("chain:"))
	fmt.Fprintf(h, "%d:%s:%d:%s:%d:%s", len(chainID), chainID, len(astID), astID, len(scopeID), scopeID)
	return kernel.FindingID("sha256:" + hex.EncodeToString(h.Sum(nil))[:16])
}

// MissingControlState says why the missing control of a near-miss chain is
// not failing. Only holding means that a safeguard is known to be in place.
type MissingControlState string

const (
	// MissingControlHolding: evaluated in the chain's scope, and it passed.
	MissingControlHolding MissingControlState = "holding"
	// MissingControlUndecided: data is missing for at least one asset in the
	// scope, so the chain may already be complete.
	MissingControlUndecided MissingControlState = "undecided"
	// MissingControlWithinLimit: at least one asset in the scope is unsafe now,
	// but still inside the control's time limit.
	MissingControlWithinLimit MissingControlState = "within_limit"
	// MissingControlNotEvaluated: no asset in the scope was judged by it.
	MissingControlNotEvaluated MissingControlState = "not_evaluated"
)

// NearMissChain represents a chain that is exactly one control short
// of firing. The controls that ARE failing are tracked alongside the
// single missing control that would complete the chain.
type NearMissChain struct {
	ChainID         kernel.ChainID     `json:"chain"`
	Description     string             `json:"description,omitempty"`
	ControlsFailing []kernel.ControlID `json:"controls_failing"`
	MissingControl  kernel.ControlID   `json:"missing_control"`
	// MissingControlState is set by risk.SetMissingControlStates.
	MissingControlState MissingControlState `json:"missing_control_state,omitempty"`
	Severity            policy.Severity     `json:"severity"`
	ScopeID             string              `json:"scope_id,omitempty"`

	// Assets is every asset whose failure fed the near miss. Not
	// serialized: it only matches the near miss to its findings.
	Assets []asset.ID `json:"-"`
}

// UncheckedChain is a chain that did not fire in a scope where at least one
// of its controls fails, and where enough others were undecided that it may
// be complete. Resources without the field that links them
// may be the only reason: then ScopeID is empty.
type UncheckedChain struct {
	ChainID           kernel.ChainID     `json:"chain"`
	Severity          policy.Severity    `json:"severity"`
	ScopeID           string             `json:"scope_id,omitempty"`
	ControlsFailing   []kernel.ControlID `json:"controls_failing"`
	ControlsUndecided []kernel.ControlID `json:"controls_undecided"`
	// MissingFields are the fields the undecided controls lack, and the field
	// that links the assets when they lack it (scope_field, or account_id for
	// scope account), sorted. Empty when the controls are undecided because of
	// too few snapshots.
	MissingFields []string `json:"missing_fields,omitempty"`
}

// HasControlsFailing reports whether any prerequisite controls are failing.
func (n *NearMissChain) HasControlsFailing() bool {
	return n != nil && len(n.ControlsFailing) > 0
}
