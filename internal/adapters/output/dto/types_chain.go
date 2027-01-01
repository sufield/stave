package dto

import (
	"github.com/sufield/stave/internal/core/asset"
	policy "github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/internal/core/findings"
	"github.com/sufield/stave/internal/core/kernel"
)

// ChainFindingDTO mirrors findings.CompoundFinding for wire output.
// Mapping is centralised in mapper_chain.go so callers outside the
// dto package never reach into internal/core/findings.
//
// JSON tags must remain identical to the source type — the
// schema is part of the out.v0.1 contract.
type ChainFindingDTO struct {
	FindingID          kernel.FindingID `json:"finding_id"`
	ChainID            kernel.ChainID   `json:"chain"`
	AssetID            asset.ID         `json:"asset_id,omitempty"`
	ScopeID            string           `json:"scope_id,omitempty"`
	ScopeField         string           `json:"scope_field,omitempty"`
	ContributingAssets []asset.ID       `json:"contributing_assets,omitempty"`
	// UnseenAssets are missing from the newest snapshot.
	UnseenAssets      []findings.UnseenAsset `json:"unseen_assets,omitempty"`
	Description       string                 `json:"description,omitempty"`
	ControlsFailing   []kernel.ControlID     `json:"controls_failing"`
	MissingSafeguards []kernel.ControlID     `json:"missing_safeguards,omitempty"`
	Severity          string                 `json:"severity"`
	Narrative         string                 `json:"narrative"`
	AttackStages      []kernel.AttackStage   `json:"attack_stages,omitempty"`
	// DependencyDiagnostics: an implicit dependency of the chain (e.g. a
	// Soufflé relation) did not run or produced nothing.
	DependencyDiagnostics []string                 `json:"dependency_diagnostics,omitempty"`
	MemberEvidence        []ChainMemberEvidenceDTO `json:"member_evidence,omitempty"`
}

// ChainMemberEvidenceDTO carries the evidence from an atomic finding
// that participates in a chain, so consumers can inspect member details
// without --include-atomic + client-side join.
type ChainMemberEvidenceDTO struct {
	ControlID         kernel.ControlID          `json:"control_id"`
	AssetID           asset.ID                  `json:"asset_id"`
	Misconfigurations []policy.Misconfiguration `json:"misconfigurations,omitempty"`
	ReasoningTrace    []MatchedClauseDTO        `json:"reasoning_trace,omitempty"`
	Delta             []DeltaPathDTO            `json:"delta,omitempty"`
}

// NearMissChainDTO mirrors findings.NearMissChain for wire output.
// A near-miss chain is one control short of firing — the "one
// misconfiguration away from an exploitable compound attack path"
// signal.
type NearMissChainDTO struct {
	ChainID         kernel.ChainID     `json:"chain"`
	Description     string             `json:"description,omitempty"`
	ControlsFailing []kernel.ControlID `json:"controls_failing"`
	MissingControl  kernel.ControlID   `json:"missing_control"`
	// MissingControlState: holding, within_limit, undecided or not_evaluated.
	MissingControlState string `json:"missing_control_state,omitempty"`
	Severity            string `json:"severity"`
	ScopeID             string `json:"scope_id,omitempty"`
}

// UncheckedChainDTO mirrors findings.UncheckedChain for wire output: a chain
// that did not fire, but may be complete because data is missing.
type UncheckedChainDTO struct {
	ChainID           kernel.ChainID     `json:"chain"`
	Severity          string             `json:"severity"`
	ScopeID           string             `json:"scope_id,omitempty"`
	ControlsFailing   []kernel.ControlID `json:"controls_failing"`
	ControlsUndecided []kernel.ControlID `json:"controls_undecided"`
	MissingFields     []string           `json:"missing_fields,omitempty"`
}
