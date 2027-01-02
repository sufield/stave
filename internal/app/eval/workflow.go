package eval

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"reflect"
	"slices"
	"sync"
	"time"

	"github.com/sufield/stave/internal/app/eval/cache"
	"github.com/sufield/stave/internal/core/asset"
	appcontracts "github.com/sufield/stave/internal/core/contracts"
	policy "github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/internal/core/evaluation"
	"github.com/sufield/stave/internal/core/evaluation/engine"
	"github.com/sufield/stave/internal/core/evaluation/risk"
	"github.com/sufield/stave/internal/core/findings"
	"github.com/sufield/stave/internal/core/kernel"
	"github.com/sufield/stave/internal/core/ports"
	"github.com/sufield/stave/internal/core/predicate"
	"github.com/sufield/stave/internal/util/sets"
)

// ObservationConfig holds the sources for security policies and cloud resource states.
type ObservationConfig struct {
	PolicySource      string
	ObservationSource string
	Stderr            io.Writer
	ActivePolicies    []policy.ControlDefinition
}

// AssessmentConfig defines the parameters and environment for a security audit.
type AssessmentConfig struct {
	ObservationConfig
	SLAThreshold        time.Duration
	Clock               ports.Clock
	Hasher              ports.Digester
	Output              io.Writer
	ExemptionRules      *policy.ExemptionConfig
	ExceptionRules      *policy.ExceptionConfig
	AcknowledgmentRules *policy.AcknowledgmentConfig
	BuildVersion        string
	CacheDir            string // where reports are cached; empty means no cache
	Metadata            evaluation.Metadata
	PredicateParser     func(any) (*policy.UnsafePredicate, error)
	PredicateEval       policy.PredicateEval
	Tracer              ports.Tracer
	ChainDefs           []policy.ChainDefinition // Optional chain definitions for risk reasoning
	// OwnChainDefs are the user's among ChainDefs. Only these get a warning
	// for a control that isn't evaluated; tests check the built-in ones.
	OwnChainDefs []policy.ChainDefinition
	// KnownControlIDs are controls that exist but may not be evaluated,
	// because a filter left them out. Chains may name them without a warning.
	KnownControlIDs []kernel.ControlID
	// UnloadedControlIDs are built-in controls that were not loaded. The
	// user's own chain that names one gets a warning that says how to load it.
	UnloadedControlIDs []kernel.ControlID
}

// AuditWorkflow orchestrates the end-to-end security assessment process.
type AuditWorkflow struct {
	ObservationRepo  appcontracts.ObservationRepository
	PolicyRepo       appcontracts.ControlRepository
	ReportPublisher  appcontracts.FindingMarshaler
	ContextEnricher  appcontracts.EnrichFunc
	SnapshotEnricher appcontracts.SnapshotEnricher
	Logger           *slog.Logger

	// cacheMu guards loadedControls / loadedSnapshots. The cache is
	// written once per PerformAssessment call and read by accessor
	// callers (post-assessment posture aggregation, reachability
	// annotation) — concurrent test harnesses or future "watch"
	// orchestrators that read the cache while a fresh assessment
	// is writing it must not race.
	cacheMu sync.RWMutex
	// loadedControls and loadedSnapshots cache the inputs used by the
	// most recent PerformAssessment call. Populated as a side effect
	// of running an assessment so callers can do post-assessment work
	// (coverage posture aggregation, reachability annotation that
	// needs the full snapshot graph) without re-loading from the
	// repos. Private now — the read-only Controls() / Snapshots()
	// accessors prevent external mutation between assessment runs.
	loadedControls  []policy.ControlDefinition
	loadedSnapshots []asset.Snapshot
}

// Controls returns the control definitions loaded by the most
// recent PerformAssessment call. Returns a copy so callers cannot
// mutate the workflow's cached slice in place.
func (w *AuditWorkflow) Controls() []policy.ControlDefinition {
	w.cacheMu.RLock()
	defer w.cacheMu.RUnlock()
	if len(w.loadedControls) == 0 {
		return nil
	}
	out := make([]policy.ControlDefinition, len(w.loadedControls))
	copy(out, w.loadedControls)
	return out
}

// Snapshots returns the asset snapshots loaded by the most recent
// PerformAssessment call. Returns a copy so callers cannot mutate
// the workflow's cached slice in place.
func (w *AuditWorkflow) Snapshots() []asset.Snapshot {
	w.cacheMu.RLock()
	defer w.cacheMu.RUnlock()
	if len(w.loadedSnapshots) == 0 {
		return nil
	}
	out := make([]asset.Snapshot, len(w.loadedSnapshots))
	copy(out, w.loadedSnapshots)
	return out
}

// PerformAssessment executes the security audit and returns the compliance report.
func (w *AuditWorkflow) PerformAssessment(ctx context.Context, cfg AssessmentConfig) (evaluation.ComplianceReport, evaluation.SecurityState, error) {
	auditData := w.prepareAuditData(ctx, cfg.ObservationConfig)
	if auditData.HasErrors() {
		return evaluation.ComplianceReport{}, evaluation.StateUnknown, auditData.FirstError()
	}
	// Hold the cache lock across BOTH enrichment and
	// publication. The enricher mutates
	// Snapshot.Identities[i].Properties in place; if the
	// publication happened first (the previous shape) a
	// concurrent w.Snapshots() reader could observe a snapshot
	// while CloudIdentity.Properties was being written to. By
	// performing enrichment under the same lock that guards the
	// cache write, every Snapshots() observer sees either
	// pre-enrichment cached data from a prior cycle or fully
	// enriched new data — never a half-mutated mid-state.
	//
	// Iter 5/6 wiring rationale: the enricher folds chain output
	// (RoleChainFact.HopType lambda_invoke_existing /
	// cfn_update_existing, RoleChainFact.ScheduledDeletionAt)
	// into the per-identity booleans the ctrl.v1 controls read
	// (`identity.escalation.confused_*.present`,
	// `identity.chain.ghost_deletion.present`). The composition
	// root supplies the concrete enricher (typically the
	// iam-package projector); this layer only sees the port to
	// keep the hexagonal app/platform boundary intact.
	w.cacheMu.Lock()
	if w.SnapshotEnricher != nil {
		for i := range auditData.Snapshots {
			w.SnapshotEnricher.EnrichSnapshot(&auditData.Snapshots[i])
		}
	}
	w.loadedControls = auditData.Controls
	w.loadedSnapshots = auditData.Snapshots
	w.cacheMu.Unlock()

	// Content-addressed cache: skip the entire engine + risk-
	// reasoning pass when (controls, observations, chains, config)
	// hash to a key we have already evaluated. The cache pays off
	// hard on the CI/CD case where a typical push doesn't touch
	// the catalog or the observation snapshot at all.
	//
	// SLA annotation is intentionally outside the cache scope —
	// clock-dependent and cheap to re-run, so cached reports stay
	// fresh on deadlines.
	// SLA configuration is intentionally excluded from the cache key.
	// SLA annotation is a post-processing step applied after cache
	// retrieval (below), so SLA policy changes correctly apply to
	// cached evaluations without requiring re-evaluation.
	cacheDir := cfg.CacheDir
	cacheKey, keyErr := assessmentCacheKey(cfg, auditData)
	if keyErr != nil {
		// An incomplete key could serve another run's report, so run
		// without the cache (an empty dir disables load and persist).
		cacheDir = ""
		if w.Logger != nil {
			w.Logger.Warn("assessment cache skipped: cannot build its key", "err", keyErr)
		}
	}
	cache := cache.New(cacheDir)

	var report evaluation.ComplianceReport
	cacheHit := false
	// A cached report has no trace, so a run that records one evaluates again.
	if cached, ok := cache.Load(cacheKey); ok && cfg.Tracer == nil {
		report = cached
		cacheHit = true
		// ControlRemediation is json:"-", so the cache's JSON
		// round-trip drops it. Re-attach it from the live control
		// set, otherwise cache hits fall back to generic
		// class-default remediation instead of the control's
		// authored guidance (cache-miss runs keep it in memory).
		rehydrateControlRemediation(&report, auditData.Controls)
		// Metadata is also json:"-" (audit.go), so the cache's JSON
		// round-trip drops it too. Re-attach the run's provenance
		// metadata from cfg, mirroring what the cache-miss path does
		// via Evaluate (evaluate_workflow.go). Without this, the warm
		// hit's ToExtensions() returns nil and the emitted output
		// silently omits the entire extensions block
		// (selected_controls_source, resolved_paths, ...).
		report.Metadata = cfg.Metadata
		if w.Logger != nil {
			w.Logger.Info("assessment cache hit", "key", cacheKey.Hex())
		}
	}

	if !cacheHit {
		var err error
		report, err = Evaluate(ctx, EvaluateInput{
			Controls:             auditData.Controls,
			Snapshots:            auditData.Snapshots,
			MaxUnsafeDuration:    cfg.SLAThreshold,
			Clock:                cfg.Clock,
			Hasher:               cfg.Hasher,
			ExemptionConfig:      cfg.ExemptionRules,
			ExceptionConfig:      cfg.ExceptionRules,
			AcknowledgmentConfig: cfg.AcknowledgmentRules,
			StaveVersion:         cfg.BuildVersion,
			InputHashes:          auditData.Hashes,
			PredicateParser:      cfg.PredicateParser,
			CELEvaluator:         cfg.PredicateEval,
			Metadata:             cfg.Metadata,
			Tracer:               cfg.Tracer,
		})
		if err != nil {
			return evaluation.ComplianceReport{}, evaluation.StateUnknown, fmt.Errorf("security assessment failed: %w", err)
		}

		// Run the risk reasoning engine: detect chain-based compound findings
		// and build an attack stage summary from the evaluation results.
		// NOTE: CompoundFindings are not counted in Summary.Violations or
		// exit code. Correct while every chain composes existing CEL
		// findings; update when Soufflé emits independent findings.
		warnOrphanedChainRefs(cfg.OwnChainDefs, auditData.Controls, cfg.KnownControlIDs, cfg.UnloadedControlIDs)
		w.enrichWithRiskReasoning(&report, auditData.Controls, cfg.ChainDefs, graphDependencyResolver{}, auditData.Snapshots)

		// Persist BEFORE the SLA pass so the cached report stays
		// clock-independent. Best-effort: a persist failure is a
		// missed optimisation, not a correctness problem, so log
		// and continue rather than poisoning the assessment.
		if persistErr := cache.Persist(cacheKey, &report); persistErr != nil {
			if w.Logger != nil {
				w.Logger.Warn("assessment cache persist failed", "err", persistErr)
			}
		}
	}

	// Post-assessment enrichment: lifecycle-deadline escalation.
	report.EnrichFindings(auditData.Controls, cfg.Clock.Now())

	if err := checkFindingAssets(&report, auditData.Snapshots); err != nil {
		return evaluation.ComplianceReport{}, evaluation.StateUnknown, err
	}
	return report, report.SecurityState, nil
}

// assessmentCacheKey builds the cache key from every input that affects
// the report. On an error the caller must not use the cache.
func assessmentCacheKey(cfg AssessmentConfig, data IntentEvaluationResult) (cache.Key, error) {
	controls, controlsErr := cache.ComputeControlsDigest(data.Controls)
	inputs, inputsErr := cache.ComputeInputHashesKey(data.Hashes)
	chains, chainsErr := cache.ComputeChainsDigest(cfg.ChainDefs)
	config, configErr := cache.ComputeConfigDigest(cache.ConfigForDigest{
		SLAThreshold:        cfg.SLAThreshold.String(),
		ExemptionRules:      cfg.ExemptionRules,
		ExceptionRules:      cfg.ExceptionRules,
		AcknowledgmentRules: cfg.AcknowledgmentRules,
		BuildVersion:        cfg.BuildVersion,
	})
	if err := errors.Join(controlsErr, inputsErr, chainsErr, configErr); err != nil {
		return cache.Key{}, err
	}
	return cache.Key{
		StaveVersion:    cfg.BuildVersion,
		EvalVersion:     engine.EvalVersion,
		ControlsDigest:  controls,
		InputHashesHash: inputs,
		ChainsDigest:    chains,
		ConfigDigest:    config,
		// PolicySource + ObservationSource are the directories the
		// user passed via --controls / --observations. These flow
		// into Run.ResolvedPaths on the report; two runs with
		// identical CONTENT at different PATHS must NOT share a
		// cache key, otherwise the second run serves a report with
		// the wrong embedded paths. Discovered when two e2e fixtures
		// with byte-identical controls/observations at different
		// testdata/e2e/<name>/ dirs cross-polluted each other's
		// outputs.
		SourcePaths: cache.ComputeSourcePathsKey(cfg.PolicySource, cfg.ObservationSource),
		// Durations and --max-unsafe verdicts are measured against
		// the evaluation clock, so a different clock must not hit
		// another run's report.
		EvalTime: cfg.Clock.Now().UTC().Format(time.RFC3339Nano),
	}, nil
}

// rehydrateControlRemediation re-attaches each finding's
// ControlRemediation from the live control set. That field is
// json:"-" and so does not survive the assessment cache's JSON
// round-trip; without this, cache hits would resolve remediation to
// the generic class-default instead of the control's authored
// guidance. Findings whose control is absent from the catalog (e.g.
// chain-emitted) are left untouched and fall back as before.
func rehydrateControlRemediation(report *evaluation.ComplianceReport, controls []policy.ControlDefinition) {
	if report == nil {
		return
	}
	remediationByID := make(map[kernel.ControlID]*policy.RemediationSpec, len(controls))
	for i := range controls {
		remediationByID[controls[i].ID] = controls[i].Remediation
	}
	attach := func(fs []evaluation.Finding) {
		for i := range fs {
			if !fs[i].HasControlRemediation() {
				if rem, ok := remediationByID[fs[i].ControlID]; ok {
					fs[i].ControlRemediation = rem
				}
			}
		}
	}
	attach(report.Findings)
	attach(report.MarkerFindings)
	attach(report.IndeterminateFindings)
	attach(report.UndecidedMarkers)
}

func (w *AuditWorkflow) prepareAuditData(ctx context.Context, cfg ObservationConfig) IntentEvaluationResult {
	intent := NewIntentEvaluation(w.ObservationRepo, w.PolicyRepo)

	// caller-supplied means: any non-nil slice (including empty)
	// — the caller is explicitly providing the control set, even
	// if that set is "no controls at all". An empty slice is a
	// legitimate input (e.g. profile-driven runs that filter to
	// zero matching controls); it must NOT fall back to loading
	// from disk, because doing so would silently re-introduce
	// controls the caller deliberately excluded.
	callerSupplied := cfg.ActivePolicies != nil

	data := intent.LoadArtifacts(ctx, IntentEvaluationConfig{
		ControlsDir:      cfg.PolicySource,
		ObservationsDir:  cfg.ObservationSource,
		RequireControls:  !callerSupplied,
		SkipControlsLoad: callerSupplied,
	})
	if callerSupplied {
		data.Controls = cfg.ActivePolicies
	}
	return data
}

// enrichWithRiskReasoning runs the chain detection engine and builds
// an attack stage summary from the evaluation results. This is the
// inference layer — it transforms individual findings into compound
// risk assessments. Single-owner semantics: report is mutated in
// place; the caller (Evaluate) is the sole owner at this point.
//
// snapshots feeds the [risk.ScopeResolver] used when a chain
// declares scope_field. Without snapshots, scope_field-bearing
// chains silently fall back to asset.ID grouping.
func (w *AuditWorkflow) enrichWithRiskReasoning(
	report *evaluation.ComplianceReport,
	controls []policy.ControlDefinition,
	chainDefs []policy.ChainDefinition,
	deps policy.DependencyResolver,
	snapshots []asset.Snapshot,
) {
	// Build per-asset failure list for asset-aware chain and
	// attack-stage analysis. Marker findings join the failure list
	// for chain detection — chains can compose marker findings
	// (e.g. "bucket is tagged phi") with violation findings (e.g.
	// "Cognito unauth role grants S3 access") into cross-resource
	// compounds. Markers stay out of Summary.Violations and the
	// attack-stage summary by design: they contribute to compound
	// risk chains but are not violations themselves.
	failures := collectFailures(report)
	report.WithinLimit = withinLimit(report)

	controlLookup := make(map[kernel.ControlID]*policy.ControlDefinition, len(controls))
	for i := range controls {
		controlLookup[controls[i].ID] = &controls[i]
	}

	if len(chainDefs) > 0 {
		scopeResolver := risk.NewScopeResolverFromSnapshots(snapshots)
		report.ChainFindings = risk.DetectChains(failures, chainDefs, controlLookup, scopeResolver)
		report.ChainFindings = risk.AnnotateDependencies(report.ChainFindings, chainDefs, deps)
		unseen := asset.Snapshots(snapshots).Unseen()
		for i := range report.ChainFindings {
			report.ChainFindings[i].MarkUnseen(unseen)
		}
		report.NearMissChains = risk.DetectNearMisses(failures, chainDefs, controlLookup, scopeResolver)
		passed, undecided := report.CollectVerdicts()
		within := make([]risk.FailingControl, len(report.WithinLimit))
		for i := range report.WithinLimit {
			within[i] = risk.FailingControl{ControlID: report.WithinLimit[i].ControlID, AssetID: report.WithinLimit[i].AssetID}
		}
		risk.SetMissingControlStates(report.NearMissChains, chainDefs, passed, slices.Collect(maps.Keys(undecided)), within, scopeResolver)
		report.UncheckedChains = risk.DetectUncheckedChains(failures, undecided, chainDefs, scopeResolver)
		report.ChainRules = risk.ChainRules(failures, chainDefs, report.ChainFindings)
	}

	// Ingest pre-computed graph-based chain findings from Soufflé
	// output. This must happen BEFORE annotation so graph findings
	// are visible to annotateChainMembership and
	// annotateExploitability.
	//
	// Both CEL and graph paths can detect compound conditions on the
	// same assets. Duplicates across paths are expected by design —
	// CEL chains fire from control-level violations while graph chains
	// fire from Datalog-derived relations (effective_access, bucket
	// hijack paths, etc.). No cross-path deduplication is performed.

	// Recompute SecurityState after graph findings are appended.
	// The assessor derives state from CEL findings only; graph chains
	// from Soufflé can fire without any individual CEL violation.
	if report.NeedsChainEscalation() {
		report.SecurityState = evaluation.StateNonCompliant
	}

	annotateChainMembership(report)
	annotateExploitability(report)
	annotateDecidingLayer(report)

	// Shared role index: compute cross-asset role sharing counts
	// from snapshot data and annotate findings on shared-role controls.
	sharedRoleIdx := risk.ComputeSharedRoleIndex(snapshots)
	annotateSharedRoles(report, sharedRoleIdx, snapshots)

	report.AttackStageSummary = buildAttackStageSummary(report, controlLookup)

	evaluation.SortFindings(report.Findings)

	// Build consolidated Issues from the findings.
	report.Issues = evaluation.BuildIssues(report.Findings)
}

// warnOrphanedChainRefs logs each chain reference to a control that is
// neither evaluated nor known. See AssessmentConfig for knownIDs and
// unloadedIDs.
func warnOrphanedChainRefs(chainDefs []policy.ChainDefinition, controls []policy.ControlDefinition, knownIDs, unloadedIDs []kernel.ControlID) {
	known, unloaded := sets.New(knownIDs...), sets.New(unloadedIDs...)
	for i := range controls {
		known.Add(controls[i].ID)
	}
	for i := range chainDefs {
		for _, cid := range chainDefs[i].ControlIDs {
			switch {
			case known.Contains(cid):
			case unloaded.Contains(cid):
				slog.Warn("chain references a built-in control that was not loaded — will never fire for this ID",
					"chain", chainDefs[i].ID, "control", cid,
					"fix", "add stave.Builtin to ControlSources, or copy the control's YAML file into your control folder")
			default:
				slog.Warn("chain references non-existent control — will never fire for this ID",
					"chain", chainDefs[i].ID, "control", cid)
			}
		}
	}
}

// withinLimit returns the risk signals that are no finding yet.
func withinLimit(report *evaluation.ComplianceReport) findings.ThresholdItems {
	reported := make(map[risk.FailingControl]bool, len(report.Findings))
	for i := range report.Findings {
		reported[report.Findings[i].ToFailingControl()] = true
	}
	var items findings.ThresholdItems
	for i := range report.RiskSignals {
		item := &report.RiskSignals[i]
		if !reported[risk.FailingControl{ControlID: item.ControlID, AssetID: item.AssetID}] {
			items = append(items, *item)
		}
	}
	return items
}

// buildAttackStageSummary sorts the checks by what the report says about them.
// The finding decides: a missing field can leave a check's verdict at violation
// or at pass. An accepted finding can be undecided too.
func buildAttackStageSummary(report *evaluation.ComplianceReport, lookup map[kernel.ControlID]*policy.ControlDefinition) map[kernel.AttackStage]string {
	passed, undecided := report.CollectVerdicts()
	var violations []risk.FailingControl
	for i := range report.Findings {
		pair := report.Findings[i].ToFailingControl()
		if report.Findings[i].IsIndeterminate() {
			undecided[pair] = nil
		} else {
			violations = append(violations, pair)
		}
	}
	within := map[risk.FailingControl]bool{}
	for i := range report.WithinLimit {
		item := &report.WithinLimit[i]
		pair := risk.FailingControl{ControlID: item.ControlID, AssetID: item.AssetID}
		if _, ok := undecided[pair]; !ok { // with too few snapshots a check is both
			within[pair] = true
		}
	}
	passed = slices.DeleteFunc(passed, func(p risk.FailingControl) bool {
		_, ok := undecided[p]
		return ok || within[p]
	})
	return risk.BuildAttackStageSummary(violations, slices.Collect(maps.Keys(undecided)), slices.Collect(maps.Keys(within)), passed, lookup)
}

func collectFailures(report *evaluation.ComplianceReport) []risk.FailingControl {
	failures := make([]risk.FailingControl, 0, len(report.Findings)+len(report.MarkerFindings))
	for i := range report.Findings {
		failures = append(failures, report.Findings[i].ToFailingControl())
	}
	for i := range report.MarkerFindings {
		failures = append(failures, report.MarkerFindings[i].ToFailingControl())
	}
	return failures
}

// chainMembers matches a chain to its findings: the same control, on an asset
// that fed the chain. With no assets recorded, the control alone decides.
type chainMembers struct {
	controls sets.Set[kernel.ControlID]
	assets   sets.Set[asset.ID]
}

func newChainMembers(controls []kernel.ControlID, assets []asset.ID) chainMembers {
	return chainMembers{controls: sets.New[kernel.ControlID](controls...), assets: sets.New[asset.ID](assets...)}
}

func (m chainMembers) contains(f *evaluation.Finding) bool {
	return m.controls.Contains(f.ControlID) && (len(m.assets) == 0 || m.assets.Contains(f.AssetID))
}

func annotateChainMembership(report *evaluation.ComplianceReport) {
	if !report.HasChainFindings() {
		return
	}

	chainEntries := buildChainMembershipEntries(report.ChainFindings)

	applyChainEntries(report.Findings, chainEntries)
	applyChainEntries(report.MarkerFindings, chainEntries)

	annotateGraphChains(report)
}

func applyChainEntries(findings []evaluation.Finding, entries []chainMembershipEntry) {
	for i := range findings {
		f := &findings[i]
		for _, ce := range entries {
			if ce.members.contains(f) {
				f.AddChainMembership(ce.membership)
			}
		}
	}
}

type chainMembershipEntry struct {
	members    chainMembers
	membership evaluation.ChainMembershipEntry
}

func buildChainMembershipEntries(chainFindings []findings.CompoundFinding) []chainMembershipEntry {
	entries := make([]chainMembershipEntry, 0, len(chainFindings))
	for i := range chainFindings {
		cf := &chainFindings[i]
		entries = append(entries, chainMembershipEntry{
			members: newChainMembers(cf.ControlsFailing, cf.Assets),
			membership: evaluation.ChainMembershipEntry{
				ChainID:       cf.ChainID,
				ChainSeverity: cf.Severity,
				StageSpan:     risk.SortStagesByKillChain(cf.AttackStages),
				Narrative:     cf.Description,
			},
		})
	}
	return entries
}

func annotateGraphChains(report *evaluation.ComplianceReport) {
	for i := range report.ChainFindings {
		cf := &report.ChainFindings[i]
		if cf.HasControlsFailing() {
			continue
		}
		membership := evaluation.ChainMembershipEntry{
			ChainID:       cf.ChainID,
			ChainSeverity: cf.Severity,
			StageSpan:     risk.SortStagesByKillChain(cf.AttackStages),
			Narrative:     cf.Description,
		}
		for j := range report.Findings {
			if report.Findings[j].AssetID == cf.AssetID {
				report.Findings[j].AddChainMembership(membership)
			}
		}
		for j := range report.MarkerFindings {
			if report.MarkerFindings[j].AssetID == cf.AssetID {
				report.MarkerFindings[j].AddChainMembership(membership)
			}
		}
	}
}

// annotateExploitability classifies each finding as exploitable, one_away,
// or reachable based on its position in the attack graph.
func annotateExploitability(report *evaluation.ComplianceReport) {
	nmEntries := buildNearMissLookup(report.NearMissChains)
	classifyExploitability(report.Findings, nmEntries)
	classifyExploitability(report.MarkerFindings, nmEntries)
}

type nearMissLookupEntry struct {
	members  chainMembers
	nearMiss evaluation.NearMissEntry
}

func buildNearMissLookup(chains []findings.NearMissChain) []nearMissLookupEntry {
	entries := make([]nearMissLookupEntry, 0, len(chains))
	for i := range chains {
		nm := &chains[i]
		entries = append(entries, nearMissLookupEntry{
			members: newChainMembers(nm.ControlsFailing, nm.Assets),
			nearMiss: evaluation.NearMissEntry{
				ChainID:             nm.ChainID,
				ChainSeverity:       nm.Severity,
				MissingControl:      nm.MissingControl,
				MissingControlState: nm.MissingControlState,
				ControlsFailing:     nm.ControlsFailing,
				Description:         nm.Description,
			},
		})
	}
	return entries
}

func classifyExploitability(fs []evaluation.Finding, nmEntries []nearMissLookupEntry) {
	for i := range fs {
		f := &fs[i]
		if f.IsChainMember() {
			f.Exploitability = evaluation.ExploitabilityExploitable
			continue
		}
		for _, ne := range nmEntries {
			if ne.members.contains(f) {
				f.NearMissChains = append(f.NearMissChains, ne.nearMiss)
			}
		}
		if len(f.NearMissChains) > 0 {
			f.Exploitability = evaluation.ExploitabilityOneAway
			continue
		}
		f.Exploitability = evaluation.ExploitabilityReachable
	}
}

// annotateDecidingLayer derives the responsible policy layer for each
// finding from its reasoning trace property paths. The mapping uses
// property path prefixes to determine which IAM policy layer the
// operator should change to remediate the finding.
func annotateDecidingLayer(report *evaluation.ComplianceReport) {
	classify := func(fs []evaluation.Finding) {
		for i := range fs {
			f := &fs[i]
			if len(f.ReasoningTrace) == 0 {
				continue
			}
			f.DecidingLayer = inferDecidingLayer(f.ReasoningTrace)
		}
	}
	classify(report.Findings)
	classify(report.MarkerFindings)
}

// inferDecidingLayer returns the layer where the fix is made, also if the control
// is about another one: a missing condition for SAML groups is added to the trust
// policy, so the layer is trust_policy. The first field that stands for a specific
// layer decides. Fields like identity.kind stand for none, so they only count when
// no other field does. A fix outside these layers, e.g. in a CloudFormation
// template or a setting of the role, has no layer.
func inferDecidingLayer(trace []evaluation.MatchedClause) evaluation.DecidingLayer {
	var general evaluation.DecidingLayer
	outside := false
	for _, mc := range trace {
		if mc.Operator == predicate.OpNe && reflect.DeepEqual(mc.ObservedValue, mc.ExpectedValue) {
			continue // The trace also lists clauses that hold.
		}
		key := string(mc.ObservationKey)
		switch {
		case mc.Operator == predicate.OpMissing, // A tag to set, or data to collect again.
			hasAnyPrefix(key, "identity.role.session_duration_excessive",
				"identity.role.agent_session_duration_excessive", "identity.federation.session_exceeds_threshold",
				"identity.analyzer.", "identity.policy.cross_account_missing_org_id", "identity.resource_policy.",
				"identity.role.is_unused", "identity.nhi_ratio_excessive", "identity.account.has_iam_users_in_management",
				"identity.management_account.", "identity.tags.", "identity.access_advisor.",
				"identity.saml.entity_id_tracked"):
			outside = true
		case hasAnyPrefix(key, "identity.trust.oidc.has_oidc_trust", "identity.trust.allows_oidc_cicd",
			"identity.trust.is_third_party", "identity.trust.allows_external_assume",
			"identity.vendor_trust.is_external_vendor", "identity.trust_policy.has_identity_federation_trust"):
			general = evaluation.LayerIdentityPolicy // They say which roles the control is about.
		case hasAnyPrefix(key, "identity.trust.oidc.has_admin_permissions", "identity.vendor_trust.reachable_sensitive_count",
			"identity.roles_anywhere.mapped_role_", "identity.role.boundary_requires_boundary_on_created",
			"identity.intent_match.", "identity.permission_drift.", "iam.has_broad_list_permissions", "account.oauth."):
			return evaluation.LayerIdentityPolicy
		case hasAnyPrefix(key, "identity.scp.", "scp.", "identity.tag_auth.sensitive_actions_tag_gated",
			"identity.tag_auth.tag_mutation_locked", "identity.tag_auth.tagger_role_protected",
			"identity.escalation.ec2_createtags_sg."):
			return evaluation.LayerSCPCeiling
		case hasAnyPrefix(key, "identity.role.boundary", "identity.role.has_boundary",
			"identity.role.has_permissions_boundary", "identity.nep.boundary"):
			return evaluation.LayerPermissionBoundary
		case hasAnyPrefix(key, "identity.trust", "identity.role.cross_account_trust",
			"identity.role.principal_is_account_root", "identity.vendor_trust",
			"identity.role.lambda_scoped", "identity.role.cross_env.", "identity.role_chain_depth",
			"identity.federation.trust_scoped_to_groups", "identity.federation.saml_audience_restricted",
			"identity.federation.requires_session_tags"):
			return evaluation.LayerTrustPolicy
		case hasAnyPrefix(key, "organization.rcp", "identity.tag_auth.session_tag_injection_blocked"):
			return evaluation.LayerResourcePolicy
		case hasAnyPrefix(key, "identity.federation", "identity.sso", "identity.oidc.",
			"identity.roles_anywhere", "identity.user.created_after_federation",
			"identity.user_count_excessive",
			"iam.federation_recommended_but_missing"):
			return evaluation.LayerFederation
		case hasAnyPrefix(key, "identity.credentials", "identity.access_keys",
			"identity.mfa", "identity.password", "identity.console_access",
			"identity.console_password", "identity.root", "identity.certificates.",
			"identity.role.long_lived_keys_present", "identity.cicd.uses_long_lived_keys",
			"identity.cicd.ai_provider.", "identity.policies.has_quarantine_policy"):
			return evaluation.LayerCredentialManagement
		case hasAnyPrefix(key, "identity."):
			general = evaluation.LayerIdentityPolicy
		}
	}
	if outside {
		return ""
	}
	return general
}

func hasAnyPrefix(s string, prefixes ...string) bool {
	for _, p := range prefixes {
		if len(s) >= len(p) && s[:len(p)] == p {
			return true
		}
	}
	return false
}

// EnrichReport applies risk reasoning (chains, attack stages, exposure
// ranking) to an evaluation report. Exported for use by the profile
// runner which bypasses the standard assessment workflow.
//
// snapshots feeds the chain-engine [risk.ScopeResolver] used by chains
// that declare scope_field. Callers that do not retain snapshots can
// pass nil; chain detection then falls back to asset.ID grouping for
// every chain (the legacy semantics).
//
// Seeds the workflow with slog.Default() so enrichWithRiskReasoning's
// Logger.Warn calls (and any future logger reads) never fire on a
// nil receiver. The previous shape constructed an AuditWorkflow{}
// with Logger==nil; the current call sites guard with `if w.Logger
// != nil` but a future reader would silently drop diagnostic output.
func EnrichReport(report *evaluation.ComplianceReport, controls []policy.ControlDefinition, chainDefs []policy.ChainDefinition, snapshots []asset.Snapshot) {
	w := &AuditWorkflow{Logger: slog.Default()}
	w.enrichWithRiskReasoning(report, controls, chainDefs, nil, snapshots)
}

// sharedRoleControlIDs lists controls that detect shared execution roles.
var sharedRoleControlIDs = map[kernel.ControlID]bool{
	"CTL.LAMBDA.ROLE.SHARED.001": true,
}

// annotateSharedRoles enriches shared-role findings with the actual
// sharing count and peer list from the shared role index.
func annotateSharedRoles(report *evaluation.ComplianceReport, idx risk.SharedRoleIndex, snapshots []asset.Snapshot) {
	if len(idx) == 0 {
		return
	}
	for i := range report.Findings {
		f := &report.Findings[i]
		if !sharedRoleControlIDs[f.ControlID] {
			continue
		}
		count, roleARN, peers := idx.SharingCount(f.AssetID, snapshots)
		if count <= 1 {
			continue
		}
		f.SharedRoleContext = &evaluation.SharedRoleContext{
			RoleARN:      roleARN,
			SharingCount: count,
			PeerAssetIDs: peers,
		}
	}
}
