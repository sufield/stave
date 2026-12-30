package report

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/sufield/stave/internal/core/asset"
	"github.com/sufield/stave/internal/core/evaluation"
	"github.com/sufield/stave/internal/core/evaluation/coverage"
	"github.com/sufield/stave/internal/core/evaluation/diagnosis"
	"github.com/sufield/stave/internal/core/evaluation/remediation"
	"github.com/sufield/stave/internal/core/findings"
	"github.com/sufield/stave/internal/core/kernel"
)

// Kind identifies the type of security report generated.
type Kind string

const (
	// KindAssessment is the primary security posture report.
	KindAssessment Kind = "ASSESSMENT"
	// KindAttestation is a verification report proving remediation or drift.
	KindAttestation Kind = "ATTESTATION"
)

// --- Security Assessment Models ---

// AssessmentRequest bundles inputs for constructing a security assessment.
type AssessmentRequest struct {
	Run                   evaluation.RunInfo
	SecurityState         evaluation.SecurityState
	RiskSignals           findings.ThresholdItems
	Findings              []remediation.Finding
	IndeterminateFindings []remediation.Finding
	UnevaluatedAssets     []evaluation.UnevaluatedAsset
	UnlistedKinds         []evaluation.UnlistedKind
	Assets                []evaluation.SeenAsset
	MarkerFindings        []remediation.Finding
	ChainFindings         []findings.CompoundFinding
	NearMissChains        []findings.NearMissChain
	UncheckedChains       []findings.UncheckedChain
	ChainRules            []findings.ChainRule
	AttackStageSummary    map[kernel.AttackStage]string
	Issues                []evaluation.Issue
	SkippedControls       []evaluation.SkippedControl
	ExemptedAssets        []asset.ExemptedAsset
	ChainSuggestions      []findings.ChainSuggestion
}

// HasFindings reports whether the assessment carries at least one
// finding. Replaces (len(a.Findings) == 0) probes at score / collect
// gating sites with a named accessor on the type.
func (a *Assessment) HasFindings() bool {
	return a != nil && len(a.Findings) > 0
}

// HasChainFindings reports whether the assessment records any compound risk chains.
func (a *Assessment) HasChainFindings() bool {
	return a != nil && len(a.ChainFindings) > 0
}

// EnsureFindings normalises the Findings slice in-place: a nil
// slice is replaced with an empty slice. Returns the (now non-nil)
// slice for fluent use. Replaces the (env.Findings == nil →
// []remediation.Finding{}) coercion that loader.ParseFindings
// applied inline so the "JSON output always carries findings: []"
// contract lives on the type that owns the slice.
//
// Named EnsureFindings rather than the plan's suggested Findings()
// because Go does not permit a method to share a name with the
// existing Findings struct field.
func (a *Assessment) EnsureFindings() []remediation.Finding {
	if a == nil {
		return []remediation.Finding{}
	}
	if a.Findings == nil {
		a.Findings = []remediation.Finding{}
	}
	return a.Findings
}

// HasTimestamp reports whether the assessment's Run carries a
// non-zero capture time. Replaces (a.Run.EvalTime.IsZero()) probes at
// snapshotID / sort sites so callers ask the type directly.
func (a *Assessment) HasTimestamp() bool {
	return a != nil && !a.Run.EvalTime.IsZero()
}

// Before reports whether this assessment was captured before other.
// Replaces (a.Run.EvalTime.Compare(b.Run.EvalTime)) inline comparators at the
// score-trend sort site with a named accessor; uses standard
// time.Before semantics so the comparator follows Go conventions.
func (a *Assessment) Before(other *Assessment) bool {
	if a == nil || other == nil {
		return false
	}
	return a.Run.EvalTime.Before(other.Run.EvalTime)
}

// SnapshotID returns the deterministic snapshot identifier
// callers (cmd/score's trend builder) attach to per-assessment
// rows: "snap-YYYYMMDD" derived from Run.EvalTime, or "" when the
// assessment carries no timestamp. Centralised here so the
// formatting rule lives on the type that owns Run.EvalTime.
func (a *Assessment) SnapshotID() string {
	if a == nil || !a.HasTimestamp() {
		return ""
	}
	return "snap-" + a.Run.EvalTime.Format("20060102")
}

// ValidateKind reports an error if the assessment's Kind discriminator
// does not match the expected value. Loaders previously did the
// (a.Kind != expected) field probe themselves; centralising the check
// keeps the discriminator-protection rule on the type that owns the
// field, so a future Kind rename or alias-handling tweak is one edit.
//
// Returns a context-rich error including both kinds so the caller can
// pass through directly without re-formatting.
func (a *Assessment) ValidateKind(expected Kind, source string) error {
	if a == nil {
		return fmt.Errorf("invalid artifact in %q: assessment is nil", source)
	}
	if a.Kind != expected {
		return fmt.Errorf("invalid artifact kind in %q: got %q, expected %q",
			source, a.Kind, expected)
	}
	return nil
}

// Assessment is the top-level schema for a security evaluation outcome.
type Assessment struct {
	SchemaVersion         kernel.Schema                 `json:"schema_version"`
	Kind                  Kind                          `json:"kind"`
	Run                   evaluation.RunInfo            `json:"run"`
	Status                evaluation.SecurityState      `json:"status"`
	AtomicFindingsOmitted bool                          `json:"atomic_findings_omitted,omitempty"`
	RiskSignals           findings.ThresholdItems       `json:"risk_signals,omitempty"`
	Findings              []remediation.Finding         `json:"findings"`
	IndeterminateFindings []remediation.Finding         `json:"indeterminate,omitempty"`
	UnevaluatedAssets     []evaluation.UnevaluatedAsset `json:"unevaluated_assets,omitempty"`
	UnlistedKinds         []evaluation.UnlistedKind     `json:"unlisted_kinds,omitempty"`
	Assets                []evaluation.SeenAsset        `json:"assets,omitempty"`
	MarkerFindings        []remediation.Finding         `json:"marker_findings,omitempty"`
	ChainFindings         []findings.CompoundFinding    `json:"chain_findings,omitempty"`
	NearMissChains        []findings.NearMissChain      `json:"near_miss_chains,omitempty"`
	UncheckedChains       []findings.UncheckedChain     `json:"unchecked_chains,omitempty"`
	ChainRules            []findings.ChainRule          `json:"chain_rules,omitempty"`
	AttackStageSummary    map[kernel.AttackStage]string `json:"attack_stage_summary,omitempty"`
	Issues                []evaluation.Issue            `json:"issues,omitempty"`
	RemediationGroups     []remediation.Group           `json:"remediation_groups,omitempty"`
	SkippedControls       []evaluation.SkippedControl   `json:"skipped_controls,omitempty"`
	ExemptedAssets        []asset.ExemptedAsset         `json:"exempted_assets,omitempty"`
	ChainSuggestions      []findings.ChainSuggestion    `json:"chain_suggestions,omitempty"`
	CoveragePosture       *coverage.CoverageIndex       `json:"-"`
	Extensions            *evaluation.Extensions        `json:"extensions,omitempty"`
}

// ErrAtomicFindingsHidden is returned when an assessment cannot be compared
// against a baseline or another run: stave apply without --include-atomic
// left the single-control findings out of the file.
var ErrAtomicFindingsHidden = errors.New("the evaluation lists only compound findings, so its single-control findings cannot be compared.\nFix: re-run stave apply with --include-atomic")

// HidesAtomicFindings reports whether the file leaves out single-control
// findings (atomic_findings_omitted).
func (a *Assessment) HidesAtomicFindings() bool {
	return a != nil && a.AtomicFindingsOmitted
}

// ViolationCount is the number of violations a gate must see: the larger
// of the listed single-control and compound findings. Suppressed
// (acknowledged or excepted) findings are not violations.
func (a *Assessment) ViolationCount() int {
	if a == nil {
		return 0
	}
	return max(len(a.activeFindings()), len(a.ChainFindings))
}

// activeFindings returns the listed single-control findings that count as
// violations: suppressed (acknowledged or excepted) ones are left out, as
// so they are not violations.
func (a *Assessment) activeFindings() []remediation.Finding {
	out := make([]remediation.Finding, 0, len(a.Findings))
	for i := range a.Findings {
		if !a.Findings[i].IsSuppressed() {
			out = append(out, a.Findings[i])
		}
	}
	return out
}

// BaselineEntries returns what a baseline records for this assessment: one
// entry per single-control finding (control + asset) and one per compound
// finding (finding_id), so a new attack chain counts as a new finding.
func (a *Assessment) BaselineEntries() []evaluation.BaselineEntry {
	if a == nil {
		return nil
	}
	entries := remediation.BaselineEntriesFromFindings(a.activeFindings())
	seen := make(map[kernel.FindingID]bool, len(a.ChainFindings))
	for i := range a.ChainFindings {
		c := &a.ChainFindings[i]
		if seen[c.FindingID] {
			continue
		}
		seen[c.FindingID] = true
		entries = append(entries, evaluation.BaselineEntry{FindingID: c.FindingID, ChainID: c.ChainID, ChainDescription: c.Description, AssetID: c.AssetID})
	}
	evaluation.SortBaselineEntries(entries)
	return entries
}

// ChainOnAsset names a chain finding by its chain and representative asset.
type ChainOnAsset struct {
	Chain kernel.ChainID
	Asset asset.ID
}

// RenamedChains returns the chain findings of a by the IDs that their chains
// had in older versions.
func (a *Assessment) RenamedChains() map[ChainOnAsset]*findings.CompoundFinding {
	out := map[ChainOnAsset]*findings.CompoundFinding{}
	for i := range a.ChainFindings {
		c := &a.ChainFindings[i]
		if rule := findings.FindChainRule(a.ChainRules, c.ChainID); rule != nil {
			for _, id := range rule.FormerIDs {
				out[ChainOnAsset{id, c.AssetID}] = c
			}
		}
	}
	return out
}

// NewAssessment constructs an Assessment with normalized slices
// (nil → [] for stable JSON output).
func NewAssessment(req AssessmentRequest) *Assessment {
	return &Assessment{
		SchemaVersion:         kernel.SchemaOutput,
		Kind:                  KindAssessment,
		Run:                   req.Run,
		Status:                req.SecurityState,
		RiskSignals:           req.RiskSignals,
		Findings:              emptyIfNil(req.Findings),
		IndeterminateFindings: req.IndeterminateFindings,
		UnevaluatedAssets:     req.UnevaluatedAssets,
		UnlistedKinds:         req.UnlistedKinds,
		Assets:                req.Assets,
		MarkerFindings:        req.MarkerFindings,
		ChainFindings:         req.ChainFindings,
		NearMissChains:        req.NearMissChains,
		UncheckedChains:       req.UncheckedChains,
		ChainRules:            req.ChainRules,
		AttackStageSummary:    req.AttackStageSummary,
		Issues:                req.Issues,
		SkippedControls:       emptyIfNil(req.SkippedControls),
		ExemptedAssets:        emptyIfNil(req.ExemptedAssets),
		ChainSuggestions:      req.ChainSuggestions,
	}
}

// --- Remediation Attestation Models ---

// Attestation represents a "before-and-after" verification of security state.
type Attestation struct {
	SchemaVersion kernel.Schema      `json:"schema_version"`
	Kind          Kind               `json:"kind"`
	Run           AttestationRunInfo `json:"run"`
	Summary       AttestationSummary `json:"summary"`
	Remediated    []AttestationEntry `json:"remediated"`
	Open          []AttestationEntry `json:"open"`
	Regressions   []AttestationEntry `json:"regressions"`
	// NotSeen are findings whose asset the newest after snapshot doesn't
	// show; Undecided those it can't decide. Neither is known to be fixed.
	NotSeen   []AttestationEntry `json:"not_seen"`
	Undecided []AttestationEntry `json:"undecided"`
	// NewChains are compound chains open after but not before;
	// ClosedChains the reverse. A new chain is a regression.
	NewChains    []AttestationChainEntry `json:"new_chains,omitempty"`
	ClosedChains []AttestationChainEntry `json:"closed_chains,omitempty"`
	// OpenChains are open in both. NotSeenChains and UndecidedChains are as
	// NotSeen and Undecided.
	OpenChains      []AttestationChainEntry `json:"open_chains,omitempty"`
	NotSeenChains   []AttestationChainEntry `json:"not_seen_chains,omitempty"`
	UndecidedChains []AttestationChainEntry `json:"undecided_chains,omitempty"`
}

// AttestationChainEntry is one compound chain that opened or closed
// between the before and after snapshots.
type AttestationChainEntry struct {
	FindingID       kernel.FindingID   `json:"finding_id"`
	Chain           kernel.ChainID     `json:"chain"`
	AssetID         asset.ID           `json:"asset_id,omitempty"`
	ControlsFailing []kernel.ControlID `json:"controls_failing"`
	// UnseenAssets are the chain's assets that weren't seen.
	UnseenAssets []findings.UnseenAsset `json:"unseen_assets,omitempty"`
	// MissingFields has the field that links the chain's assets when they lack
	// it now.
	MissingFields []string `json:"missing_fields,omitempty"`
}

// AttestationRunInfo contains metadata for the verification process.
type AttestationRunInfo struct {
	ToolVersion     string        `json:"tool_version"`
	Offline         bool          `json:"offline"`
	EvalTime        time.Time     `json:"eval_time"`
	SLAThreshold    time.Duration `json:"-"`
	BeforeSnapshots int           `json:"before_snapshots"`
	AfterSnapshots  int           `json:"after_snapshots"`
}

// MarshalJSON renders SLAThreshold as a human-readable string
// (e.g. "168h0m0s") instead of raw nanoseconds.
func (v AttestationRunInfo) MarshalJSON() ([]byte, error) {
	type alias AttestationRunInfo
	data, err := json.Marshal(&struct {
		SLA string `json:"sla_threshold"`
		alias
	}{
		SLA:   v.SLAThreshold.String(),
		alias: alias(v),
	})
	if err != nil {
		return nil, fmt.Errorf("marshal attestation run info: %w", err)
	}
	return data, nil
}

// AttestationSummary provides aggregate counts for remediation verification.
type AttestationSummary struct {
	PreviousViolations int `json:"previous_violations"`
	CurrentViolations  int `json:"current_violations"`
	Remediated         int `json:"remediated"`
	Open               int `json:"open"`
	Regressions        int `json:"regressions"`
	NotSeen            int `json:"not_seen"`
	Undecided          int `json:"undecided"`
}

// HasRegressions reports whether any regressions were introduced.
func (s AttestationSummary) HasRegressions() bool {
	return s.Regressions > 0
}

// HasOpen reports whether any violations remain open.
func (s AttestationSummary) HasOpen() bool {
	return s.Open > 0
}

// IsRegressionFree reports whether remediation introduced no regressions.
func (s AttestationSummary) IsRegressionFree() bool {
	return !s.HasRegressions()
}

// HasViolations reports whether any outstanding violations (open or regression) exist.
func (s AttestationSummary) HasViolations() bool {
	return s.Open > 0 || s.Regressions > 0
}

// TotalOutstanding returns the sum of open and regression violations.
func (s AttestationSummary) TotalOutstanding() int {
	return s.Open + s.Regressions
}

// HasRegressions reports whether any regressions were introduced.
func (a *Attestation) HasRegressions() bool {
	return a != nil && a.Summary.HasRegressions()
}

// IsRegressionFree reports whether remediation introduced no regressions.
func (a *Attestation) IsRegressionFree() bool {
	return a != nil && a.Summary.IsRegressionFree()
}

// HasViolations reports whether any outstanding violations exist.
func (a *Attestation) HasViolations() bool {
	return a != nil && a.Summary.HasViolations()
}

// TotalOutstanding returns the count of remaining and introduced violations.
func (a *Attestation) TotalOutstanding() int {
	if a == nil {
		return 0
	}
	return a.Summary.TotalOutstanding()
}

// AttestationEntry identifies a specific resource-control pairing.
type AttestationEntry struct {
	ControlID   kernel.ControlID `json:"control_id"`
	ControlName string           `json:"control_name"`
	AssetID     asset.ID         `json:"asset_id"`
	AssetType   kernel.AssetType `json:"asset_type"`
	// LastSeenAt is set in NotSeen; MissingFields and Reason in Undecided.
	LastSeenAt    time.Time `json:"last_seen_at,omitzero"`
	MissingFields []string  `json:"missing_fields,omitempty"`
	Reason        string    `json:"reason,omitempty"`
}

// AttestationRequest bundles inputs for constructing an Attestation.
type AttestationRequest struct {
	Run             AttestationRunInfo
	Summary         AttestationSummary
	Remediated      []AttestationEntry
	Open            []AttestationEntry
	Regressions     []AttestationEntry
	NotSeen         []AttestationEntry
	Undecided       []AttestationEntry
	NewChains       []AttestationChainEntry
	ClosedChains    []AttestationChainEntry
	OpenChains      []AttestationChainEntry
	NotSeenChains   []AttestationChainEntry
	UndecidedChains []AttestationChainEntry
}

// NewAttestation constructs an Attestation with normalized slices.
func NewAttestation(req AttestationRequest) *Attestation {
	return &Attestation{
		SchemaVersion:   kernel.SchemaOutput,
		Kind:            KindAttestation,
		Run:             req.Run,
		Summary:         req.Summary,
		Remediated:      emptyIfNil(req.Remediated),
		Open:            emptyIfNil(req.Open),
		Regressions:     emptyIfNil(req.Regressions),
		NotSeen:         emptyIfNil(req.NotSeen),
		Undecided:       emptyIfNil(req.Undecided),
		NewChains:       req.NewChains,
		ClosedChains:    req.ClosedChains,
		OpenChains:      req.OpenChains,
		NotSeenChains:   req.NotSeenChains,
		UndecidedChains: req.UndecidedChains,
	}
}

// --- Readiness (Tool Health) Models ---

// Readiness captures the tool's self-diagnostic or pre-flight state.
type Readiness struct {
	SchemaVersion kernel.Schema     `json:"schema_version"`
	Report        *diagnosis.Report `json:"report"`
}

// NewReadiness constructs a Readiness report with a defensive copy of
// the report to prevent caller-side mutation of the output.
func NewReadiness(report *diagnosis.Report) *Readiness {
	if report == nil {
		return &Readiness{
			SchemaVersion: kernel.SchemaDiagnose,
			Report:        &diagnosis.Report{Issues: []diagnosis.Insight{}},
		}
	}

	cp := *report
	cp.Issues = append([]diagnosis.Insight(nil), report.Issues...)
	if cp.Issues == nil {
		cp.Issues = []diagnosis.Insight{}
	}

	return &Readiness{
		SchemaVersion: kernel.SchemaDiagnose,
		Report:        &cp,
	}
}

// --- Helpers ---

// emptyIfNil returns an empty non-nil slice when in is nil, ensuring
// JSON marshaling produces [] instead of null.
func emptyIfNil[T any](in []T) []T {
	if in == nil {
		return []T{}
	}
	return in
}
