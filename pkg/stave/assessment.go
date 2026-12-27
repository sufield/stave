package stave

import (
	"time"

	"github.com/sufield/stave/internal/core/evaluation"
	"github.com/sufield/stave/internal/core/evaluation/coverage"
)

// Assessment is the full result of [Apply]. The shape is a trimmed
// view of the internal evaluation report; fields not listed here
// are omitted by design. Add fields when a consumer demonstrates a
// concrete need.
// Callers: outside this repository, in bucket-intent, stave-explorer, stave-grc, stave-hackerone-tests, stave-preflight.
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
}

// RunInfo records execution metadata for the evaluation.
type RunInfo struct {
	// StaveVersion is the engine version that produced this
	// assessment.
	StaveVersion string

	// Now is the evaluator's effective current time (either the
	// caller-supplied Config.EvalTime or the real clock at run time).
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
