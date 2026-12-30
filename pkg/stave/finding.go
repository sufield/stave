package stave

import (
	"time"

	"github.com/sufield/stave/internal/core/evaluation"
)

// Finding is a per-(control, asset) violation record.
//
// This is a trimmed view of the engine's internal finding shape.
// Fields that are CLI-adapter-specific (chain membership annotations, reachability context) or
// not yet earned through consumer evidence are omitted. Add them
// here when a consumer demonstrates a concrete need.
// Callers: outside this repository, in bucket-intent, stave-explorer, stave-hackerone-tests, stave-preflight.
type Finding struct {
	// FindingID is a stable fingerprint over (control, asset).
	FindingID FindingID

	// ControlID identifies the fired control.
	ControlID ControlID

	// ControlName is the control's human-readable name.
	ControlName string

	// ControlDescription is the control's description from the catalog.
	ControlDescription string

	// Exploitability is the finding's exploitability assessment
	// ("reachable", ...); empty when not assessed.
	Exploitability string

	// DecidingLayer names the analytical layer that decided the
	// verdict; empty when not recorded.
	DecidingLayer string

	// ControlCCMV4 lists the CSA CCM v4 control IDs the control maps to.
	ControlCCMV4 []string

	// AssetID identifies the failing asset.
	AssetID AssetID

	// AssetType categorizes the failing asset.
	AssetType AssetType

	// Severity is the control's declared severity.
	Severity Severity

	// Classification marks the control's semantic role. Consumers
	// filtering "is this asset actually in the unsafe state?"
	// select [StateAssertion]; absence and parameterized checks
	// answer different questions and belong in separate buckets.
	Classification Classification

	// ScopeTags carries the control's scope_tags field. In
	// practice tags like "aws" or "s3" — the catalog is growing
	// more discriminating tags (e.g. "public-access") over time.
	ScopeTags []ScopeTag

	// ControlCompliance maps framework identifiers (e.g. "hipaa",
	// "soc2", "pci") to the specific citation the control
	// satisfies. Empty when the control declares no framework
	// mappings.
	ControlCompliance map[string]string

	// Remediation is the guidance the catalog authored for this
	// control. Zero value means the control declared no custom
	// remediation; the engine falls back to class-based defaults.
	Remediation Remediation

	// ReasoningTrace lists the predicate clauses the engine
	// evaluated to produce this finding, paired with the observed
	// values from the snapshot. Useful for explaining why a
	// finding fired. Also the backing data for the OBSERVED
	// section when adopters render the full triage chain.
	ReasoningTrace []MatchedClause

	// Defect / Infection / Failure carry the authored triage
	// chain from Andreas Zeller's Why Programs Fail, applied to
	// cloud misconfigurations. Copied from the control's YAML
	// metadata at evaluation time. Empty when the control hasn't
	// been authored for the failure-theory chain yet; consumer
	// rendering should skip empty sections rather than emit
	// placeholders.
	Defect    string
	Infection string
	Failure   string

	// ControlScope is the cardinality of the control's predicate
	// reasoning: "atomic" (single asset) or "compound" (multi-
	// asset). Orthogonal to [Classification]. Compound is Stave-
	// distinctive territory — per-resource framework scanners miss
	// these by construction. Empty for legacy / in-flight controls
	// the build-time classifier hasn't run on yet.
	ControlScope string

	// CorpusReference cites the real-world attack pattern the
	// control detects (MITRE technique, incident, Stratus Red
	// Team scenario, etc.). Required on catalog side when
	// ControlScope == "compound". Format is free-text with a
	// recommended prefix schema; see DOCTRINE.md for examples.
	CorpusReference string

	// Suppression is the record that accepts this finding: who, why and until
	// when. Nil when nobody accepted it. An expired record stays here, so
	// use [Finding.IsSuppressed] to know if it still counts.
	Suppression *Suppression

	// Delta is the mechanically-derived set of fix paths. Each
	// DeltaPath is an independent change that eliminates this
	// finding. For AND predicates, any single path suffices. Nil
	// when derivation is not possible.
	Delta []DeltaPath

	// ChainMembership lists the compound-risk chains this finding
	// participates in. Empty when no chain's escalation threshold
	// was met OR when the library was run without chain definitions
	// loaded. See Assessment.ChainFindings for the top-level chain
	// entries referenced by ChainID.
	ChainMembership []ChainMembershipEntry

	// AssetLastSeenAt is when the asset was last captured, if the newest
	// snapshot of its collector lacks it: it was deleted, or not covered.
	// Zero when the asset was seen.
	AssetLastSeenAt time.Time

	// Reachability carries IAM-graph context for this finding —
	// populated when the snapshot includes identity data and the
	// reachability annotator has run. Nil when no IAM context was
	// available.
	Reachability *Reachability

	// LifecycleDeadline is the service deprecation date from the
	// control's lifecycle block (e.g. "2027-01-31"). Empty when
	// the control has no lifecycle deadline.
	LifecycleDeadline string

	// LifecycleDaysRemaining is the days until the deprecation
	// deadline, computed at eval time. Nil when no deadline.
	LifecycleDaysRemaining *int

	// LifecycleEscalatedSeverity carries the post-escalation
	// severity when the finding's control is approaching its
	// deprecation deadline. Empty when no escalation applied.
	LifecycleEscalatedSeverity Severity

	// FirstUnsafeAt is the snapshot timestamp at which the engine
	// first observed this asset in an unsafe state. Zero-valued
	// when the engine hasn't computed lifecycle data (typically
	// when only a single snapshot was loaded). Mirrors the
	// internal Evidence.FirstUnsafeAt field; surfaced here so
	// solver-facing exports (GraphExport.FindingNode) can reason
	// about exposure dwell time without re-reading evaluation
	// internals.
	FirstUnsafeAt time.Time

	// LastSeenUnsafeAt is the snapshot timestamp at which the
	// engine most recently observed the asset still in an unsafe
	// state. Zero when no lifecycle data is available. Equal to
	// FirstUnsafeAt when only one unsafe snapshot was observed.
	LastSeenUnsafeAt time.Time

	// UnsafeDurationHours is the elapsed time (in hours) between
	// FirstUnsafeAt and the evaluation's `now`. Zero when no
	// lifecycle data is available. The same value the engine
	// uses to compare against `--max-unsafe`.
	UnsafeDurationHours float64

	// ContributingFactIDs lists the SIR fact_ids that describe the
	// configuration properties of this finding's asset. Use these
	// to grep from a CEL finding back to the specific JSONL triples
	// and SMT-LIB assertions emitted by `stave-reason export sir`, closing
	// the trace from finding → fact → property → engine verdict.
	//
	// Populated when the apply pipeline can build a SIR document
	// alongside the evaluation report. Empty when SIR-extraction
	// was skipped (the field is omitempty in JSON output, so
	// downstream consumers that ignore it see no schema change).
	//
	// Today the correlation key is asset_id — every fact whose
	// Subject equals AssetID is included, regardless of which CEL
	// predicate referenced which property. A future iteration may
	// narrow the set to facts whose property_path matches the
	// control's predicate references.
	ContributingFactIDs []string `json:"contributing_fact_ids,omitempty"`
}

// HasTemporalEvidence reports whether the finding carries any
// historical context — non-zero FirstUnsafeAt / LastSeenUnsafeAt,
// or a positive UnsafeDurationHours. False means the finding is
// a single point-in-time observation with no dwell-time data.
//
// Centralising the zero-check here lets export builders (and
// downstream solver code reasoning about transient vs persistent
// findings) ask the high-level question "is this lifecycle worth
// reporting?" rather than checking three fields individually.
// Adding a new temporal field later is a one-line update here
// instead of a hunt across every consumer.
//
// Value receiver to match the existing Frameworks() convention on
// this type — recvcheck flags mixed receivers.
func (f Finding) HasTemporalEvidence() bool {
	return !f.FirstUnsafeAt.IsZero() ||
		!f.LastSeenUnsafeAt.IsZero() ||
		f.UnsafeDurationHours > 0
}

// Suppression records who accepted a finding, why and until when.
type Suppression = evaluation.Suppression

// IsSuppressed reports whether the finding is an accepted risk. Such a
// finding is not a violation and doesn't change the exit code of the CLI.
func (f Finding) IsSuppressed() bool {
	return f.Suppression != nil && f.Suppression.Valid
}

// Reachability is the IAM-graph context for a finding. Carries the
// counts the blast-radius scorer used and the highest-privilege
// principal that can reach this asset. Mirrored from the internal
// shape so the public surface stays stable across engine refactors.
type Reachability struct {
	TotalReachablePrincipals   int
	PrivilegedPrincipalCount   int
	HighestPrivilegePrincipal  string
	ExternalPrincipalReachable bool
}

// MatchedClause is one predicate leaf clause evaluated against a
// snapshot. Aliased from the internal evaluation package.
type MatchedClause = evaluation.MatchedClause

// DeltaPath represents one independent fix that eliminates a finding.
type DeltaPath struct {
	PropertyLabel string // human-readable property name
	PropertyPath  string // raw observation path
	CurrentValue  string // observed value from snapshot
	FixAction     string // change needed to eliminate finding
}

// Remediation is the catalog-authored remediation guidance for a
// control. The fields are copied from the control's RemediationSpec
// in the YAML.
type Remediation struct {
	// Description is a brief human-readable summary.
	Description string

	// Action is the control's static remediation guidance, as
	// written in its YAML. It may quote example CLI commands with
	// placeholders such as <id>; Stave does not fill them in.
	Action string

	// Example shows a concrete usage, when the catalog declared
	// one.
	Example string

	// Confidence is the catalog's confidence (0-1) that Changes fix
	// the finding; 0 when not declared.
	Confidence float64

	// Changes are the property changes that would fix the finding.
	Changes []PropertyChange
}

// PropertyChange is one property edit that would fix a finding.
type PropertyChange struct {
	PropertyPath   string
	CurrentValue   string
	RequiredValue  string
	HasSafeDefault bool
}
