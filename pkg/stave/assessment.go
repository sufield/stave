package stave

import (
	"time"

	"github.com/sufield/stave/internal/core/asset"
	"github.com/sufield/stave/internal/core/evaluation"
	"github.com/sufield/stave/internal/core/evaluation/coverage"
	"github.com/sufield/stave/internal/core/findings"
)

// Assessment is the full result of [Apply]. The shape is a trimmed
// view of the internal evaluation report; fields not listed here
// are omitted by design. Add fields when a consumer demonstrates a
// concrete need.
type Assessment struct {
	// SchemaVersion identifies the evaluation output schema
	// version (e.g. "out.v0.1").
	SchemaVersion string

	// Status is the high-level security posture.
	Status Status

	// Run records metadata about the evaluation execution.
	Run RunInfo

	// UnevaluatedAssets are assets of the latest snapshot that no
	// control evaluated: no control applies to their type, or every
	// control that applies reads none of their fields. A clean result
	// says nothing about them.
	UnevaluatedAssets []UnevaluatedAsset

	// Findings is every per-(control, asset) violation, ordered
	// by control ID, asset ID and finding ID.
	Findings []Finding

	// MarkerFindings are fact-recording findings emitted by
	// TypeMarker controls (e.g. "this S3 bucket is tagged
	// data-classification=phi"). They participate in chain
	// detection so cross-resource compounds can compose them with
	// violation findings, but never count toward Status
	// or exit codes. Empty when the catalog
	// has no marker controls.
	MarkerFindings []Finding

	// Issues consolidates findings that share a root cause. One
	// underlying misconfiguration produces one Issue regardless
	// of how many controls fire on it. Every finding is a member
	// of exactly one Issue.
	Issues []Issue

	// Coverage aggregates per-tool, per-domain coverage posture
	// derived from the control catalog's alternatives annotations.
	// Empty when no alternatives are authored or no inventories
	// are bundled.
	Coverage CoveragePosture

	// SilentRiskControls lists controls that may have produced
	// false PASS verdicts because required observation fields were
	// absent. When non-empty, the assessment's violation count may
	// undercount the true risk. Consumers should treat these as
	// "findings we can't produce yet" rather than "no problem."
	SilentRiskControls []SilentRiskControl

	// ChainFindings are compound-risk chains detected during
	// evaluation — sets of co-failing controls that together
	// represent a compound attack path. Each ChainFinding
	// references individual member findings via ControlsFailing
	// (and every matching finding carries the reverse link in its
	// ChainMembership slice).
	//
	// Empty when Config.ChainsDir is unset and no embedded chain
	// catalog is bundled, OR when no chain's escalation threshold
	// was met on the observation set.
	ChainFindings []ChainFinding

	// UncheckedChains are chains that did not fire, but that missing data
	// kept from being ruled out.
	UncheckedChains []UncheckedChain

	// Indeterminate lists the control/asset pairs the engine could not
	// decide because a field the control reads is missing. They are
	// neither findings nor passes (the CLI exits 5 when these exist and
	// there are no findings).
	Indeterminate []Finding

	// WithinLimit are the assets that are unsafe now, but for less time than
	// the control or Config.MaxUnsafe allows, so they are no findings yet. Conclude: something is
	// wrong today. It becomes a finding at DueAt unless somebody fixes it.
	// A file doesn't hold LastSeenUnsafe.
	WithinLimit []ThresholdItem

	// UndecidedMarkers are the marker controls that couldn't tell whether they
	// apply, because a field is missing. Conclude: a compound risk that needs the
	// marker may be there and not reported. UncheckedChains lists the chains that
	// the missing data left open.
	UndecidedMarkers []Finding

	// UnlistedKinds are the assets whose kind Stave doesn't know for their type,
	// such as "iam_role" instead of "role". Conclude: the controls for that kind
	// didn't check them. Correct the kind in the snapshot and run again.
	UnlistedKinds []UnlistedKind

	// Scope says which controls Config.ControlIDPrefix left out; nil means none.
	// Conclude: the result says nothing about what those controls check. It doesn't
	// count built-in controls that Config.ControlsDir or ControlSources replaced.
	Scope *Scope

	// NotSaved names the fields of this Assessment that [LoadAssessment] couldn't
	// fill, because the file doesn't hold them. Conclude: an empty field that is
	// named here is unknown, not "none". Coverage, SilentRiskControls and
	// UndecidedMarkers are never in a file; run [Apply] to get them. Empty after
	// Apply.
	NotSaved []string

	// UnreadPolicies are the IAM policies that are there but can't be read. Role
	// chains and permissions that depend on them are missing from the findings'
	// fact IDs, and [ExtractFacts] refuses the snapshot. Empty when there are none.
	UnreadPolicies []UnreadPolicy

	// ExemptedAssets are the assets that no control evaluated because they
	// match a rule in Config.ExemptionRules, each with that rule's pattern
	// and reason.
	ExemptedAssets []ExemptedAsset
}

// ThresholdItem is an asset that a control finds unsafe, and when its time limit
// ends.
type ThresholdItem = findings.ThresholdItem

// UnlistedKind is an asset with a kind that its type doesn't allow: the field, its
// value, and the values that are allowed.
type UnlistedKind = evaluation.UnlistedKind

// Scope says which controls didn't run, and why.
type Scope = evaluation.Scope

// UnreadPolicy is an IAM policy that is there but can't be read.
type UnreadPolicy = evaluation.UnreadPolicy

// ExemptedAsset is an asset left out by an exemption rule.
type ExemptedAsset = asset.ExemptedAsset

// RunInfo records execution metadata for the evaluation.
type RunInfo struct {
	// StaveVersion is the engine version that produced this
	// assessment.
	StaveVersion string

	// EvalTime is the evaluator's effective current time in UTC:
	// Config.EvalTime, or the real time of the run.
	EvalTime time.Time

	// MaxUnsafe is the maximum-unsafe-duration threshold used
	// during evaluation.
	MaxUnsafe time.Duration
}

// CoveragePosture is the per-tool, per-domain coverage aggregation.
// Aliased from the internal coverage package; shape is consumer-
// friendly (outer key: tool identifier; inner key: domain).
type CoveragePosture = coverage.CoverageIndex

// DomainCoverage is the per-(tool, domain) coverage summary.
// Aliased for the same reason as [CoveragePosture].
type DomainCoverage = coverage.DomainCoverage

// UnevaluatedAsset identifies an asset no control evaluated.
type UnevaluatedAsset struct {
	AssetID   string
	AssetType string
}

func convertUnevaluatedAssets(in []evaluation.UnevaluatedAsset) []UnevaluatedAsset {
	if len(in) == 0 {
		return nil
	}
	out := make([]UnevaluatedAsset, len(in))
	for i, u := range in {
		out[i] = UnevaluatedAsset{AssetID: string(u.AssetID), AssetType: string(u.AssetType)}
	}
	return out
}
