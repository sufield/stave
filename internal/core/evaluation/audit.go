package evaluation

import (
	"time"

	"github.com/sufield/stave/internal/core/asset"
	policy "github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/internal/core/evidence"
	"github.com/sufield/stave/internal/core/findings"
	"github.com/sufield/stave/internal/core/kernel"
)

// ConfidenceLevel quantifies the certainty of an evaluation result.
type ConfidenceLevel string

const (
	ConfidenceHigh         ConfidenceLevel = "HIGH"
	ConfidenceMedium       ConfidenceLevel = "MEDIUM"
	ConfidenceLow          ConfidenceLevel = "LOW"
	ConfidenceInconclusive ConfidenceLevel = "INCONCLUSIVE"
)

// ConfidenceBasis distinguishes how a ConfidenceLevel was derived.
// Coverage-derived HIGH (multi-snapshot duration check with sufficient
// observation span) and policy-assigned HIGH (zero-threshold state
// check, no coverage signal) carry different epistemic meaning.
type ConfidenceBasis string

const (
	// BasisCoverage means confidence was derived from the observation
	// coverage calculator (gap-to-threshold ratio).
	BasisCoverage ConfidenceBasis = "coverage"
	// BasisPolicy means confidence was assigned by policy (e.g.
	// zero-threshold controls that bypass the coverage calculator).
	BasisPolicy ConfidenceBasis = "policy"
)

// SecurityState classifies the high-level security posture of the environment.
type SecurityState string

const (
	StateCompliant    SecurityState = "COMPLIANT"
	StateAtRisk       SecurityState = "AT_RISK"
	StateNonCompliant SecurityState = "NON_COMPLIANT"
	// StateInconclusive means no violation was found but safety is not
	// proven: some checks are indeterminate or some assets were not
	// evaluated (exit 5).
	StateInconclusive SecurityState = "INCONCLUSIVE"
	// StateUnknown is the explicit zero/error value: used when an
	// assessment short-circuits before posture can be derived (data
	// load failed, audit prep errored). Callers comparing posture
	// strings should not collapse this to "" silently — that path
	// previously rendered an unset wire field that downstream
	// consumers could not distinguish from a missing assessment.
	StateUnknown SecurityState = ""
)

// DeriveSecurityState maps the run's results to a posture: any active
// violation is non-compliant; otherwise a run that leaves anything
// undecided (unproven) is inconclusive; otherwise any upcoming threshold
// breach is at risk. COMPLIANT therefore means every check of every asset
// was decided and none failed.
func DeriveSecurityState(hasViolations, unproven bool, upcoming findings.ThresholdItems) SecurityState {
	if hasViolations {
		return StateNonCompliant
	}
	if unproven {
		return StateInconclusive
	}
	if upcoming.HasAnyRisk() {
		return StateAtRisk
	}
	return StateCompliant
}

// Verdict represents the final outcome of a security control check against a resource.
type Verdict string

const (
	VerdictViolation     Verdict = Verdict(kernel.VerdictViolation)
	VerdictPass          Verdict = Verdict(kernel.VerdictPass)
	VerdictInconclusive  Verdict = Verdict(kernel.VerdictInconclusive)
	VerdictNotApplicable Verdict = Verdict(kernel.VerdictNotApplicable)
	VerdictSkipped       Verdict = Verdict(kernel.VerdictSkipped)
)

// ResourceCheck captures the granular result for a single control/asset pairing.
type ResourceCheck struct {
	ControlID       kernel.ControlID   `json:"control_id"`
	AssetID         asset.ID           `json:"asset_id"`
	AssetType       kernel.AssetType   `json:"asset_type"`
	AssetDomain     kernel.AssetDomain `json:"asset_domain"`
	Verdict         Verdict            `json:"verdict"`
	Confidence      ConfidenceLevel    `json:"confidence"`
	ConfidenceBasis ConfidenceBasis    `json:"confidence_basis,omitempty"`
	Evidence        *Evidence          `json:"evidence,omitempty"`
	TemporalRisk    string             `json:"temporal_risk,omitempty"`
	Reason          string             `json:"reason,omitempty"`
	// ShortCoverage is set on an inconclusive check whose only problem is
	// that the snapshots cover too little time for the control's limit.
	ShortCoverage bool `json:"-"`
}

// MarkInconclusive shifts a check to an inconclusive state with a specific explanation.
func (c *ResourceCheck) MarkInconclusive(reason string) {
	if c == nil {
		return
	}
	c.Verdict = VerdictInconclusive
	c.Confidence = ConfidenceInconclusive
	c.Reason = reason
}

// IsViolation reports whether the check produced a violation
// verdict. Replaces the c.Verdict == VerdictViolation comparisons
// at the assessor / evidence-hook / domain-summary / verify / export
// call sites so a future verdict-vocabulary change is a single-line
// edit on the type rather than a sweep.
func (c *ResourceCheck) IsViolation() bool {
	return c != nil && c.Verdict == VerdictViolation
}

// IsPass reports whether the check produced a pass verdict.
func (c *ResourceCheck) IsPass() bool {
	return c != nil && c.Verdict == VerdictPass
}

// IsInconclusive reports whether the check produced an inconclusive
// verdict — usually missing data or a degraded predicate evaluation
// rather than a definite pass/fail.
func (c *ResourceCheck) IsInconclusive() bool {
	return c != nil && c.Verdict == VerdictInconclusive
}

// UnevaluatedAsset is an asset in the latest snapshot that no control
// evaluated: no control applies to its type, or every control that
// applies reads only fields the asset does not have, so it could only
// pass vacuously. A run with such assets proves nothing about them.
type UnevaluatedAsset struct {
	AssetID   asset.ID         `json:"asset_id"`
	AssetType kernel.AssetType `json:"asset_type"`
}

// UnlistedKind is an asset with a kind that Stave's list of asset types doesn't
// allow. The controls that depend on the kind are undecided for it.
type UnlistedKind struct {
	AssetID   asset.ID         `json:"asset_id"`
	AssetType kernel.AssetType `json:"asset_type"`
	asset.UnlistedKind
}

// UnreadPolicy is an IAM policy that is there but can't be read. The facts that
// depend on it are missing.
type UnreadPolicy struct {
	AssetID   asset.ID         `json:"asset_id"`
	AssetType kernel.AssetType `json:"asset_type"`
	Field     string           `json:"field"`
}

// SeenAsset says when an asset was last captured, so that a comparison can tell
// a fixed asset from one that is missing.
type SeenAsset struct {
	AssetID    asset.ID  `json:"asset_id"`
	LastSeenAt time.Time `json:"last_seen_at,omitzero"`
	// NotSeen: it is missing from its collector's newest snapshot.
	NotSeen bool `json:"not_seen,omitempty"`
}

// SkippedControl identifies a control that was ignored during the run.
type SkippedControl struct {
	ControlID   kernel.ControlID `json:"control_id"`
	ControlName string           `json:"control_name"`
	Reason      string           `json:"reason"`
}

// ComplianceReport is the root aggregate of an evaluation execution.
//
// Findings carries violations only — the items that count toward
// Summary.Violations, flip SecurityState, and trigger exit code 3.
//
// MarkerFindings carries findings emitted by TypeMarker controls:
// fact-recording predicates that are NOT violations in isolation
// (e.g. "this S3 bucket is tagged data-classification=phi"). They
// participate in chain detection so cross-resource compounds can
// compose them with violation findings, but never affect posture
// or exit codes on their own.
type ComplianceReport struct {
	Run           RunInfo                 `json:"run"`
	SecurityState SecurityState           `json:"security_state"`
	RiskSignals   findings.ThresholdItems `json:"risk_signals,omitempty"`
	// WithinLimit are the risk signals without a finding: the asset is unsafe
	// now, and still inside its time limit. The JSON has them in risk_signals.
	WithinLimit           findings.ThresholdItems `json:"-"`
	Findings              []Finding               `json:"findings"`
	IndeterminateFindings []Finding               `json:"indeterminate_findings,omitempty"`
	UnevaluatedAssets     []UnevaluatedAsset      `json:"unevaluated_assets,omitempty"`
	UnlistedKinds         []UnlistedKind          `json:"unlisted_kinds,omitempty"`
	UnreadPolicies        []UnreadPolicy          `json:"unread_policies,omitempty"`
	Assets                []SeenAsset             `json:"assets,omitempty"`
	MarkerFindings        []Finding               `json:"marker_findings,omitempty"`
	// UndecidedMarkers are markers whose field is missing. Chain detection
	// reads them; no report lists them.
	UndecidedMarkers   []Finding                     `json:"-"`
	Issues             []Issue                       `json:"issues,omitempty"`
	ChainFindings      []findings.CompoundFinding    `json:"chain_findings,omitempty"`
	NearMissChains     []findings.NearMissChain      `json:"near_miss_chains,omitempty"`
	UncheckedChains    []findings.UncheckedChain     `json:"unchecked_chains,omitempty"`
	ChainRules         []findings.ChainRule          `json:"chain_rules,omitempty"`
	AttackStageSummary map[kernel.AttackStage]string `json:"attack_stage_summary,omitempty"`
	SkippedControls    []SkippedControl              `json:"skipped_controls,omitempty"`
	ExemptedAssets     []asset.ExemptedAsset         `json:"exempted_assets,omitempty"`
	Metadata           Metadata                      `json:"-"`
	Checks             []ResourceCheck               `json:"checks,omitempty"`
	EvidencePackage    *evidence.EvidencePackage     `json:"evidence_package,omitempty"`

	// CompoundOnlyMode signals that atomic findings were suppressed from
	// output (compound-only default). Renderers use this to emit the
	// suppressed count in the summary line.
	CompoundOnlyMode bool `json:"compound_only_mode,omitempty"`

	// Omitted counts what the output leaves out. Set while rendering.
	Omitted Omitted `json:"-"`

	// EmptyLists makes the JSON write empty lists too, so that a reader can tell
	// "none" from "not saved". Set while rendering.
	EmptyLists bool `json:"-"`

	// Scope says which controls didn't run. Nil when all did. Not in the cache:
	// the flags of this run decide.
	Scope *Scope `json:"-"`

	// UnchainedHighSeverity lists control IDs of critical/high findings
	// not covered by any compound chain — potential blind spots.
	UnchainedHighSeverity []string `json:"unchained_high_severity,omitempty"`

	// ChainSuggestions lists candidate chain definitions inferred from
	// unchained controls that co-fail on the same asset(s).
	ChainSuggestions []findings.ChainSuggestion `json:"chain_suggestions,omitempty"`
}

// HasChainFindings reports whether the report contains at least one compound chain finding.
func (r *ComplianceReport) HasChainFindings() bool {
	return r != nil && len(r.ChainFindings) > 0
}

// NeedsChainEscalation reports whether chain findings exist that have
// not yet been reflected in SecurityState.
func (r *ComplianceReport) NeedsChainEscalation() bool {
	return r.HasChainFindings() && r.SecurityState != StateNonCompliant
}

// HasFindings reports whether the report contains at least one finding.
func (r *ComplianceReport) HasFindings() bool {
	return r != nil && len(r.Findings) > 0
}

// HasNearMissChains reports whether the report records any near-miss attack chains.
func (r *ComplianceReport) HasNearMissChains() bool {
	return r != nil && len(r.NearMissChains) > 0
}

// TopNearMissChain returns the highest-severity near-miss chain, or nil
// when there are none. Ties keep the first entry in report order, so
// the choice is deterministic given the engine's sorted output.
func (r *ComplianceReport) TopNearMissChain() *findings.NearMissChain {
	if !r.HasNearMissChains() {
		return nil
	}
	top := &r.NearMissChains[0]
	for i := 1; i < len(r.NearMissChains); i++ {
		if r.NearMissChains[i].Severity.Compare(top.Severity) > 0 {
			top = &r.NearMissChains[i]
		}
	}
	return top
}

// HasIssues reports whether the report records any non-finding issues or errors.
func (r *ComplianceReport) HasIssues() bool {
	return r != nil && len(r.Issues) > 0
}

// HasConsolidatedIssues reports whether the report records at least one
// issue that consolidates multiple member findings.
func (r *ComplianceReport) HasConsolidatedIssues() bool {
	if !r.HasIssues() {
		return false
	}
	for i := range r.Issues {
		if r.Issues[i].IsConsolidated() {
			return true
		}
	}
	return false
}

// HasAttackStageSummary reports whether attack stages are mapped in the summary.
func (r *ComplianceReport) HasAttackStageSummary() bool {
	return r != nil && len(r.AttackStageSummary) > 0
}

// HasSkippedControls reports whether any controls were skipped during evaluation.
func (r *ComplianceReport) HasSkippedControls() bool {
	return r != nil && len(r.SkippedControls) > 0
}

// GetFindingByResource retrieves a finding for a specific control/asset pair.
func (r *ComplianceReport) GetFindingByResource(ctlID kernel.ControlID, astID asset.ID) *Finding {
	for i := range r.Findings {
		if r.Findings[i].ControlID == ctlID && r.Findings[i].AssetID == astID {
			return &r.Findings[i]
		}
	}
	return nil
}

// FindByID returns the finding matching the given FindingID and ok =
// true; ok = false when no finding matches. Replaces the
// open-coded scan in text/finding_writer's Issues renderer where
// a member-FindingID needs to resolve back to its (Control, Asset)
// pair.
func (r *ComplianceReport) FindByID(fid string) (*Finding, bool) {
	if r == nil {
		return nil, false
	}
	for i := range r.Findings {
		if string(r.Findings[i].FindingID) == fid {
			return &r.Findings[i], true
		}
	}
	return nil, false
}

// IndeterminateCount is the number of results the engine could not decide:
// indeterminate findings plus checks that failed to evaluate or ran on a
// clamped window.
func (r *ComplianceReport) IndeterminateCount() int {
	if r == nil {
		return 0
	}
	n := len(r.IndeterminateFindings)
	for i := range r.Checks {
		if !r.Checks[i].IsInconclusive() {
			continue
		}
		switch r.Checks[i].Reason {
		case asset.ReasonInconclusiveEvaluationError, asset.ReasonInconclusiveClampedWindow:
			n++
		}
	}
	return n
}

// EnrichFindings runs the post-assessment annotation pipeline:
// lifecycle-deadline escalation.
func (r *ComplianceReport) EnrichFindings(controls []policy.ControlDefinition, evalTime time.Time) {
	if r == nil {
		return
	}
	ctlLookup := make(map[kernel.ControlID]*policy.ControlDefinition, len(controls))
	for i := range controls {
		ctlLookup[controls[i].ID] = &controls[i]
	}

	for i := range r.Findings {
		ctl := ctlLookup[r.Findings[i].ControlID]
		if ctl != nil {
			r.Findings[i].AnnotateLifecycleDeadline(ctl, evalTime)
		}
	}
}
