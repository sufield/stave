package dto

import (
	"time"

	"github.com/sufield/stave/internal/core/evaluation"
	"github.com/sufield/stave/internal/core/findings"
	"github.com/sufield/stave/internal/core/kernel"
)

// RunInfoDTO mirrors evaluation.RunInfo.
type RunInfoDTO struct {
	StaveVersion      string          `json:"tool_version"`
	Offline           bool            `json:"offline"`
	EvalTime          time.Time       `json:"eval_time"`
	MaxUnsafeDuration kernel.Duration `json:"sla_threshold"`
	InputHashes       *InputHashesDTO `json:"input_hashes,omitempty"`
	PolicyFingerprint kernel.Digest   `json:"policy_fingerprint,omitempty"`
	EvaluatedState    string          `json:"evaluated_state"`
}

// InputHashesDTO mirrors evaluation.InputHashes.
type InputHashesDTO struct {
	Files   map[string]kernel.Digest `json:"files"`
	Overall kernel.Digest            `json:"overall"`
}

// ExtensionsDTO mirrors evaluation.Extensions.
type ExtensionsDTO struct {
	SelectedSource      string             `json:"selected_controls_source,omitempty"`
	ResolvedPaths       map[string]string  `json:"resolved_paths,omitempty"`
	ResolvedControlIDs  []kernel.ControlID `json:"resolved_control_ids,omitempty"`
	PackRegistryVersion string             `json:"pack_registry_version,omitempty"`
	PackRegistryHash    kernel.Digest      `json:"pack_registry_hash,omitempty"`
}

// IssueDTO mirrors evaluation.Issue for JSON output.
type IssueDTO struct {
	IssueID           string   `json:"issue_id"`
	AssetID           string   `json:"asset_id"`
	SharedKeys        []string `json:"shared_keys"`
	HeadlineFindingID string   `json:"headline_finding_id"`
	MemberFindingIDs  []string `json:"member_finding_ids"`
}

// IndeterminateDTO represents a control check that could not be completed
// because required observation fields were absent from the snapshot.
type IndeterminateDTO struct {
	ControlID     string   `json:"control_id"`
	ControlName   string   `json:"control_name"`
	Severity      string   `json:"severity"`
	AssetID       string   `json:"asset_id"`
	AssetType     string   `json:"asset_type"`
	Verdict       string   `json:"verdict"`
	MissingFields []string `json:"missing_fields"`
	GapCause      string   `json:"gap_cause"`
	Reason        string   `json:"reason,omitempty"`
	// PassesNow: the newest snapshot passes; only the history falls short.
	PassesNow bool `json:"passes_now,omitempty"`
}

// ResultDTO is the top-level evaluation output envelope content.
type ResultDTO struct {
	SchemaVersion kernel.Schema            `json:"schema_version"`
	Kind          string                   `json:"kind"`
	Run           RunInfoDTO               `json:"run"`
	SecurityState evaluation.SecurityState `json:"status"`
	// AtomicFindingsOmitted is true when findings[] leaves out the
	// single-control findings behind the listed compound findings
	// (stave apply without --include-atomic).
	AtomicFindingsOmitted bool `json:"atomic_findings_omitted,omitempty"`
	// These count the results that the report leaves out: active single-control
	// findings, undecided results and unchecked chains.
	ViolationsOmitted      int `json:"violations_omitted,omitempty"`
	IndeterminateOmitted   int `json:"indeterminate_omitted,omitempty"`
	UncheckedChainsOmitted int `json:"unchecked_chains_omitted,omitempty"`
	// Scope says which controls didn't run, when some didn't.
	Scope             *evaluation.Scope     `json:"scope,omitempty"`
	RiskSignals       []AtRiskItemDTO       `json:"risk_signals,omitzero"`
	Findings          []FindingDTO          `json:"findings"`
	Indeterminate     []IndeterminateDTO    `json:"indeterminate,omitzero"`
	UnevaluatedAssets []UnevaluatedAssetDTO `json:"unevaluated_assets,omitzero"`
	// UnlistedKinds are the assets with a kind that no control asks for.
	UnlistedKinds []evaluation.UnlistedKind `json:"unlisted_kinds,omitzero"`
	// UnreadPolicies are the IAM policies that can't be read.
	UnreadPolicies []evaluation.UnreadPolicy `json:"unread_policies,omitzero"`
	// Assets is listed with --include-atomic, for stave diff.
	Assets          []evaluation.SeenAsset `json:"assets,omitempty"`
	MarkerFindings  []FindingDTO           `json:"marker_findings,omitzero"`
	ChainFindings   []ChainFindingDTO      `json:"chain_findings,omitzero"`
	NearMissChains  []NearMissChainDTO     `json:"near_miss_chains,omitempty"`
	UncheckedChains []UncheckedChainDTO    `json:"unchecked_chains,omitzero"`
	// ChainRules is listed with --include-atomic, for stave diff.
	ChainRules        []findings.ChainRule  `json:"chain_rules,omitempty"`
	Issues            []IssueDTO            `json:"issues,omitzero"`
	RemediationGroups []RemediationGroupDTO `json:"remediation_groups,omitempty"`
	SkippedControls   []SkippedControlDTO   `json:"skipped_controls,omitempty"`
	ExemptedAssets    []ExemptedAssetDTO    `json:"exempted_assets,omitzero"`
	CoveragePosture   CoveragePostureDTO    `json:"coverage_posture,omitempty"`
	Extensions        *ExtensionsDTO        `json:"extensions,omitempty"`
}

// UnevaluatedAssetDTO is an asset that no control evaluated: no control
// applies to its type, or the ones that do read none of its fields.
type UnevaluatedAssetDTO struct {
	AssetID   string `json:"asset_id"`
	AssetType string `json:"asset_type"`
}
