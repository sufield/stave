package evaluation

import (
	"cmp"
	"log/slog"
	"maps"
	"slices"
	"time"

	"github.com/sufield/stave/internal/core/asset"
	policy "github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/internal/core/evidence"
	"github.com/sufield/stave/internal/core/findings"
	"github.com/sufield/stave/internal/core/kernel"
	"github.com/sufield/stave/internal/util/sets"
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
	// StateUnknown is the explicit zero/error value: used when an
	// assessment short-circuits before posture can be derived (data
	// load failed, audit prep errored). Callers comparing posture
	// strings should not collapse this to "" silently — that path
	// previously rendered an unset wire field that downstream
	// consumers could not distinguish from a missing assessment.
	StateUnknown SecurityState = ""
)

// SecurityState derives the overall posture from the summary's
// violation count plus the supplied risk-signal set.
// NON_COMPLIANT when any active violations exist, AT_RISK when no
// violations but at least one upcoming-risk signal fires,
// COMPLIANT otherwise.
//
// Methodised so callers stop open-coding the (violations > 0) /
// (HasAnyRisk) precedence and so a future precedence change is one
// edit on the type. The signature still takes upcoming as an
// argument because risk-signal computation lives outside the
// summary's own state — the summary owns counts, not the timeline
// data that produces signals.
func (s ComplianceSummary) SecurityState(upcoming findings.ThresholdItems) SecurityState {
	if s.Violations > 0 {
		return StateNonCompliant
	}
	if upcoming.HasAnyRisk() {
		return StateAtRisk
	}
	return StateCompliant
}

// DeriveSecurityState is a thin wrapper around
// ComplianceSummary.SecurityState for callers that have a violation
// count in hand without a full summary value yet (assessor at the
// moment it constructs the report). New code should prefer the
// method when a summary already exists.
func DeriveSecurityState(violations int, upcoming findings.ThresholdItems) SecurityState {
	return ComplianceSummary{Violations: violations}.SecurityState(upcoming)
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

// ComplianceSummary provides high-level metrics for an evaluation run.
type ComplianceSummary struct {
	TotalAssets                 int                  `json:"total_assets"`
	ExposedResources            int                  `json:"exposed_resources"`
	Violations                  int                  `json:"violations"`
	Indeterminate               int                  `json:"indeterminate,omitempty"`
	Unevaluated                 int                  `json:"unevaluated,omitempty"`
	FrameworkReadiness          []FrameworkReadiness `json:"framework_readiness,omitempty"`
	FrameworkCitationsSatisfied int                  `json:"framework_citations_satisfied,omitempty"`
	SuperFix                    *SuperFix            `json:"super_fix,omitempty"`
	NearbyFrameworks            []NearbyFramework    `json:"nearby_frameworks,omitempty"`
}

// HasIndeterminate reports whether the evaluation encountered indeterminate findings.
func (s ComplianceSummary) HasIndeterminate() bool {
	return s.Indeterminate > 0
}

// HasUnevaluated reports whether some asset was not evaluated by any
// control that reads its configuration.
func (s ComplianceSummary) HasUnevaluated() bool {
	return s.Unevaluated > 0
}

// UnevaluatedAsset is an asset in the latest snapshot that no control
// evaluated: no control applies to its type, or every control that
// applies reads only fields the asset does not have, so it could only
// pass vacuously. A run with such assets proves nothing about them.
type UnevaluatedAsset struct {
	AssetID   asset.ID         `json:"asset_id"`
	AssetType kernel.AssetType `json:"asset_type"`
}

// HasFrameworkReadiness reports whether any framework readiness assessments are available.
func (s ComplianceSummary) HasFrameworkReadiness() bool {
	return len(s.FrameworkReadiness) > 0
}

// HasFrameworkCitationsSatisfied reports whether any framework citations are covered.
func (s ComplianceSummary) HasFrameworkCitationsSatisfied() bool {
	return s.FrameworkCitationsSatisfied > 0
}

// HasSuperFix reports whether a high-impact remediation (SuperFix) was identified.
func (s ComplianceSummary) HasSuperFix() bool {
	return s.SuperFix != nil
}

// HasNearbyFrameworks reports whether any nearby framework candidates were detected.
func (s ComplianceSummary) HasNearbyFrameworks() bool {
	return len(s.NearbyFrameworks) > 0
}

// FrameworkReadiness shows per-framework compliance scores.
type FrameworkReadiness struct {
	Framework        string `json:"framework"`
	TotalControls    int    `json:"total_controls"`
	PassingControls  int    `json:"passing_controls"`
	ReadinessPercent int    `json:"readiness_percent"`
}

// HasMappedControls reports whether the framework has at least one mapped control.
func (r FrameworkReadiness) HasMappedControls() bool {
	return r.TotalControls > 0
}

// SuperFix identifies the single highest-impact remediation —
// the violated control that satisfies the most framework citations.
type SuperFix struct {
	ControlID      kernel.ControlID `json:"control_id"`
	FrameworkCount int              `json:"framework_count"`
	Frameworks     []string         `json:"frameworks"`
	CitationsFixed int              `json:"citations_fixed"`
}

// NearbyFramework is a framework the user did not request but is
// nearly compliant with based on the evaluated controls.
type NearbyFramework struct {
	Framework        string `json:"framework"`
	ReadinessPercent int    `json:"readiness_percent"`
	GapCount         int    `json:"gap_count"`
}

// CalculateReadiness computes per-framework readiness scores from
// the evaluated controls and findings. Each framework is scored
// independently: readiness = passing / total × 100.
func (r *ComplianceReport) CalculateReadiness(frameworks []string, allControlIDs []kernel.ControlID, controlCompliance map[kernel.ControlID]map[policy.ComplianceFramework]string) {
	if len(frameworks) == 0 {
		return
	}

	failingIDs := sets.New[kernel.ControlID]()
	for i := range r.Findings {
		failingIDs.Add(r.Findings[i].ControlID)
	}

	readiness, totalCitations := tallyFrameworkReadiness(frameworks, allControlIDs, controlCompliance, failingIDs)
	r.Summary.FrameworkReadiness = readiness
	r.Summary.FrameworkCitationsSatisfied = totalCitations

	// Super-Fix: find the violated control covering the most frameworks.
	r.Summary.SuperFix = computeSuperFix(failingIDs, controlCompliance, frameworks)

	// Nearby frameworks: check all frameworks for near-readiness.
	requestedSet := sets.New[string](frameworks...)
	r.Summary.NearbyFrameworks = computeNearbyFrameworks(failingIDs, allControlIDs, controlCompliance, requestedSet)
}

func tallyFrameworkReadiness(frameworks []string, allControlIDs []kernel.ControlID, controlCompliance map[kernel.ControlID]map[policy.ComplianceFramework]string, failingIDs sets.Set[kernel.ControlID]) ([]FrameworkReadiness, int) {
	var totalCitations int
	readiness := make([]FrameworkReadiness, 0, len(frameworks))
	for _, fw := range frameworks {
		total := 0
		passing := 0
		for _, ctlID := range allControlIDs {
			cc, ok := controlCompliance[ctlID]
			if !ok {
				continue
			}
			if _, hasFW := cc[policy.ComplianceFramework(fw)]; !hasFW {
				continue
			}
			total++
			if !failingIDs.Contains(ctlID) {
				passing++
				totalCitations++
			}
		}
		pct := 0
		if total > 0 {
			pct = passing * 100 / total
		}
		readiness = append(readiness, FrameworkReadiness{
			Framework:        fw,
			TotalControls:    total,
			PassingControls:  passing,
			ReadinessPercent: pct,
		})
	}
	return readiness, totalCitations
}

func computeSuperFix(failingIDs sets.Set[kernel.ControlID], controlCompliance map[kernel.ControlID]map[policy.ComplianceFramework]string, frameworks []string) *SuperFix {
	fwSet := sets.New[string](frameworks...)

	// Iterate control IDs in sorted order so that when several controls
	// tie for the maximum framework count, the winner is deterministic
	// (the lexicographically-smallest control ID, via the strict > below)
	// rather than chosen by Go map iteration order — identical inputs must
	// yield identical "most impactful fix" recommendations.
	sortedIDs := slices.Sorted(maps.Keys(failingIDs))

	var best *SuperFix
	for _, ctlID := range sortedIDs {
		cc, ok := controlCompliance[ctlID]
		if !ok {
			continue
		}
		var fws []string
		for fw := range cc {
			if fwSet.Contains(string(fw)) {
				fws = append(fws, string(fw))
			}
		}
		// Sort the framework list so SuperFix.Frameworks is stable too.
		slices.Sort(fws)
		if len(fws) > 0 && (best == nil || len(fws) > best.FrameworkCount) {
			best = &SuperFix{
				ControlID:      ctlID,
				FrameworkCount: len(fws),
				Frameworks:     fws,
				CitationsFixed: len(fws),
			}
		}
	}
	return best
}

func computeNearbyFrameworks(failingIDs sets.Set[kernel.ControlID], allControlIDs []kernel.ControlID, controlCompliance map[kernel.ControlID]map[policy.ComplianceFramework]string, requestedSet sets.Set[string]) []NearbyFramework {
	// Discover all frameworks across all controls.
	allFWs := sets.New[string]()
	for _, cc := range controlCompliance {
		for fw := range cc {
			if !requestedSet.Contains(string(fw)) {
				allFWs.Add(string(fw))
			}
		}
	}

	var nearby []NearbyFramework
	for fw := range allFWs {
		if nf, ok := computeFrameworkReadiness(fw, failingIDs, allControlIDs, controlCompliance); ok {
			nearby = append(nearby, nf)
		}
	}
	// allFWs is a set (map) iterated in random order; sort the result by
	// framework name so the nearby-frameworks report section is stable
	// between runs with identical inputs (mirrors CompareBaseline's
	// SortBaselineEntries). Rendered directly in finding_writer.go.
	slices.SortFunc(nearby, func(a, b NearbyFramework) int {
		return cmp.Compare(a.Framework, b.Framework)
	})
	return nearby
}

func computeFrameworkReadiness(fw string, failingIDs sets.Set[kernel.ControlID], allControlIDs []kernel.ControlID, controlCompliance map[kernel.ControlID]map[policy.ComplianceFramework]string) (NearbyFramework, bool) {
	total := 0
	passing := 0
	for _, ctlID := range allControlIDs {
		cc, ok := controlCompliance[ctlID]
		if !ok {
			continue
		}
		if _, has := cc[policy.ComplianceFramework(fw)]; !has {
			continue
		}
		total++
		if !failingIDs.Contains(ctlID) {
			passing++
		}
	}
	if total == 0 {
		return NearbyFramework{}, false
	}
	pct := passing * 100 / total
	if pct < 80 {
		return NearbyFramework{}, false
	}
	return NearbyFramework{
		Framework:        fw,
		ReadinessPercent: pct,
		GapCount:         total - passing,
	}, true
}

// InputFreshness summarises the age of the input snapshots relative to
// a staleness threshold. Populated by the post-eval freshness pass
// (FM-034). Nil when --skip-freshness is active or no threshold applies.
type InputFreshness struct {
	MostRecent     string  `json:"most_recent"`
	AgeHours       float64 `json:"age_hours"`
	ThresholdHours float64 `json:"threshold_hours"`
	Stale          bool    `json:"stale"`
	StaleFindings  int     `json:"stale_findings"`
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
	Run                   RunInfo                       `json:"run"`
	Summary               ComplianceSummary             `json:"summary"`
	SecurityState         SecurityState                 `json:"security_state"`
	RiskSignals           findings.ThresholdItems       `json:"risk_signals,omitempty"`
	Findings              []Finding                     `json:"findings"`
	IndeterminateFindings []Finding                     `json:"indeterminate_findings,omitempty"`
	UnevaluatedAssets     []UnevaluatedAsset            `json:"unevaluated_assets,omitempty"`
	MarkerFindings        []Finding                     `json:"marker_findings,omitempty"`
	Issues                []Issue                       `json:"issues,omitempty"`
	ChainFindings         []findings.CompoundFinding    `json:"chain_findings,omitempty"`
	NearMissChains        []findings.NearMissChain      `json:"near_miss_chains,omitempty"`
	AttackStageSummary    map[kernel.AttackStage]string `json:"attack_stage_summary,omitempty"`
	TopExposures          []findings.ExposureRank       `json:"top_exposures,omitempty"`
	InputFreshness        *InputFreshness               `json:"input_freshness,omitempty"`
	SkippedControls       []SkippedControl              `json:"skipped_controls,omitempty"`
	ExemptedAssets        []asset.ExemptedAsset         `json:"exempted_assets,omitempty"`
	Metadata              Metadata                      `json:"-"`
	Checks                []ResourceCheck               `json:"checks,omitempty"`
	EvidencePackage       *evidence.EvidencePackage     `json:"evidence_package,omitempty"`

	// CompoundOnlyMode signals that atomic findings were suppressed from
	// output (compound-only default). Renderers use this to emit the
	// suppressed count in the summary line.
	CompoundOnlyMode      bool            `json:"compound_only_mode,omitempty"`
	SuppressedAtomicCount int             `json:"suppressed_atomic_count,omitempty"`
	SuppressedBySeverity  *SeverityCounts `json:"suppressed_by_severity,omitempty"`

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

// HasTopExposures reports whether the report records critical-path top exposures.
func (r *ComplianceReport) HasTopExposures() bool {
	return r != nil && len(r.TopExposures) > 0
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

// CountBySeverity tallies the report's findings by the four named
// severity tiers (plus Info for unrecognised values). Wraps the
// package-level CountBySeverity free function so callers can ask
// the report directly — replaces
// evaluation.CountBySeverity(report.Findings) with
// report.CountBySeverity() at the cmd/collect score-summary site.
func (r *ComplianceReport) CountBySeverity() SeverityCounts {
	if r == nil {
		return SeverityCounts{}
	}
	return CountBySeverity(r.Findings)
}

// SLASummary returns the (total, breached) pair that summarises the
// report's SLA posture: total counts findings carrying an SLA
// deadline; breached counts the subset that have lapsed past it.
// Mirrors report.Assessment.SLASummary so callers holding either
// shape can ask the same question of the same name.
//
// Returns (0, 0) on a nil receiver so the cmd/collect posture-score
// path stays non-panicking.
func (r *ComplianceReport) SLASummary() (total, breached int) {
	if r == nil {
		return 0, 0
	}
	for i := range r.Findings {
		f := &r.Findings[i]
		if !f.HasSLA() {
			continue
		}
		total++
		if f.IsOverdue() {
			breached++
		}
	}
	return total, breached
}

// HasAnySLABreach reports whether any finding has breached its SLA,
// regardless of severity. Encapsulates the "scan findings to set a
// caller-side flag" loop the apply runner used to do so callers ask
// the report directly instead of iterating Findings themselves.
func (r *ComplianceReport) HasAnySLABreach() bool {
	if r == nil {
		return false
	}
	for i := range r.Findings {
		if r.Findings[i].IsAnyBreach() {
			return true
		}
	}
	return false
}

// HasCriticalSLABreach reports whether any finding has breached its
// SLA AND is (or escalated to) Critical severity. Used by the apply
// runner's exit-code gate; mirrors HasAnySLABreach so the gating logic
// stays one method call wide.
func (r *ComplianceReport) HasCriticalSLABreach() bool {
	if r == nil {
		return false
	}
	for i := range r.Findings {
		if r.Findings[i].IsCriticalSLABreach() {
			return true
		}
	}
	return false
}

// EnrichFindings runs the post-assessment annotation pipeline in the
// required order: SLA annotation first, then lifecycle-deadline
// escalation. Encapsulates the ordering constraint so callers don't
// need to know that chain detection reads SLA state set by the SLA
// pass. Logger is optional (nil suppresses warnings).
func (r *ComplianceReport) EnrichFindings(controls []policy.ControlDefinition, slaCfg *SLAConfig, evalTime time.Time, logger *slog.Logger) {
	if r == nil {
		return
	}
	ctlLookup := make(map[kernel.ControlID]*policy.ControlDefinition, len(controls))
	for i := range controls {
		ctlLookup[controls[i].ID] = &controls[i]
	}

	if slaCfg != nil {
		for i := range r.Findings {
			ctl := ctlLookup[r.Findings[i].ControlID]
			if ctl == nil {
				if logger != nil {
					logger.Warn("sla annotation skipped: control not in catalog",
						"control_id", r.Findings[i].ControlID,
						"asset_id", r.Findings[i].AssetID)
				}
				continue
			}
			r.Findings[i].AnnotateSLA(ctl, slaCfg)
		}
	}

	for i := range r.Findings {
		ctl := ctlLookup[r.Findings[i].ControlID]
		if ctl != nil {
			r.Findings[i].AnnotateLifecycleDeadline(ctl, evalTime)
		}
	}
}
