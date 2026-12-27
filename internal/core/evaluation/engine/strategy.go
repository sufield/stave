package engine

import (
	"fmt"
	"log/slog"
	"time"

	"github.com/sufield/stave/internal/core/ports"

	"github.com/sufield/stave/internal/core/asset"
	policy "github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/internal/core/evaluation"
)

// strategyDeps abstracts the Assessor capabilities that strategies need,
// decoupling them from the concrete Assessor type. Methods are
// capitalized so they don't collide with the unexported field names
// of the same concept on the Assessor itself (Go differentiates by
// case but the duplicate-name diagnostic fires at compile time).
type strategyDeps interface {
	slaThresholdFor(ctl *policy.ControlDefinition) time.Duration
	confidenceCalculator() evaluation.ConfidenceCalculator
	Logger() *slog.Logger
	PredicateParser() policy.PredicateParser
	currentSpan() ports.AssessmentSpan
}

// strategy defines how different control types analyze a lifecycle.
type strategy interface {
	Evaluate(t *asset.ExposureLifecycle, now time.Time, ids IdentityIndex) (evaluation.ResourceCheck, []*evaluation.Finding)
}

// Compile-time interface assertions.
var (
	_ strategy = (*unsafeStateStrategy)(nil)
	_ strategy = (*unsafeDurationStrategy)(nil)
	_ strategy = (*unsafeRecurrenceStrategy)(nil)
	_ strategy = (*prefixExposureStrategy)(nil)
	_ strategy = (*unsupportedStrategy)(nil)
)

// validateCoverage runs the standard coverage check used by every
// duration- or recurrence-style strategy: minimum coverage span equal
// to the threshold (or recurrence window), and a maximum gap between
// snapshots of the same length. Returns (reason, false) when coverage
// is insufficient and the caller should downgrade to INCONCLUSIVE.
//
// The validator was constructed inline by both unsafeDurationStrategy
// and unsafeRecurrenceStrategy with identical field assignments —
// centralizing the construction makes the "what does sufficient
// coverage mean" decision live in one place.
func validateCoverage(deps strategyDeps, t *asset.ExposureLifecycle, minSpan time.Duration) (string, bool) {
	// Route through NewCoverageValidator so the constructor's
	// invariants (minSpan > 0, minSpan >= maxGap) catch a
	// misconfigured strategy before it produces a permanently-
	// passing or never-firing validator. The previous shape used
	// a struct literal that bypassed those checks; a future minor
	// edit to either threshold could land an inconsistent pair
	// without anyone noticing.
	// The allowed gap is the control's own window: a gap shorter than the
	// window cannot hide an exposure that lasts longer than it.
	v, err := NewCoverageValidator(minSpan, minSpan)
	if err != nil {
		// Treat a misconfigured validator as "coverage cannot
		// be assessed" — force INCONCLUSIVE downstream rather
		// than letting evaluation continue with a struct that
		// would have produced wrong verdicts. Logged at Debug, not
		// Warn: with a single snapshot the span is legitimately
		// zero, so this fires on ordinary one-shot evaluations and
		// is not operator-actionable — surfacing it at warn level
		// is stderr noise. Visible under -v for diagnosis.
		deps.Logger().Debug("strategy: coverage validator misconfigured; returning insufficient coverage",
			"min_span", minSpan, "error", err)
		return fmt.Sprintf("coverage validator misconfigured: %v", err), false
	}
	return v.IsSufficient(t)
}

// emitViolationFinding builds the violation finding for a duration-style
// control and finalizes the observation row. Centralizes the
// CreateDurationFinding-call → nil-guard → durErr-warning →
// finalizeRow(VerdictViolation) sequence repeated by both
// unsafeStateStrategy and unsafeDurationStrategy. A change to the
// "what does a violation row look like" contract now lands in one place.
//
// On unrecoverable construction failure, returns the row marked
// INCONCLUSIVE and nil findings — the assessor counts violations from
// the findings slice, so emitting a Violation verdict without a finding
// would inflate report totals.
func emitViolationFinding(
	deps strategyDeps,
	ctl *policy.ControlDefinition,
	t *asset.ExposureLifecycle,
	maxUnsafe time.Duration,
	now time.Time,
	ids IdentityIndex,
	observation evaluation.ResourceCheck,
) (evaluation.ResourceCheck, []*evaluation.Finding) {
	observation.TemporalRisk = t.FormatExposureSummary(maxUnsafe, now)
	finding, durErr := CreateDurationFinding(DurationFindingInput{
		ExposureLifecycle: t,
		Control:           ctl,
		Threshold:         maxUnsafe,
		EvalTime:          now,
		Identities:        ids.At(t.LastObservedAt()),
		PredicateParser:   deps.PredicateParser(),
	})
	// CreateDurationFinding's contract is "(*Finding, error)" with the
	// finding always non-nil. If a future refactor returns nil anyway,
	// we cannot describe the violation — downgrade to INCONCLUSIVE so
	// the assessor's violation count stays consistent with the findings
	// list. The alternative (emit VerdictViolation with empty findings)
	// inflates the violations summary above the visible finding count.
	if finding == nil {
		deps.Logger().Warn("CreateDurationFinding returned nil finding; downgrading verdict to INCONCLUSIVE to keep counts consistent",
			"control", ctl.ID, "asset", t.ID())
		observation.MarkInconclusive("violation finding could not be constructed")
		return observation, nil
	}
	findings := []*evaluation.Finding{finding}
	if durErr != nil {
		// CHOSEN APPROACH: subsume durErr into the finding's
		// EvidenceInvalid flag rather than returning it.
		//
		// Why not propagate the error: strategy.Evaluate returns
		// (evaluation.ResourceCheck, []*evaluation.Finding) — adding
		// a third error slot would ripple through every strategy
		// implementation and every collector RecordCheck path, and
		// the call site (assessor.applyControl) has no useful
		// recovery for "duration arithmetic missed by 1ns" beyond
		// the same evidence-invalid flagging we do here.
		//
		// Why not an error accumulator on session/collector: the
		// failure is per-finding, not per-session, and operators
		// already get the per-finding signal via the EvidenceInvalid
		// flag in the rendered output. A separate accumulator would
		// duplicate that channel and force every renderer to consult
		// it.
		//
		// The verdict still stands — CreateDurationFinding's contract
		// is "the asset is in violation; I couldn't compute exact
		// dwell" — but evidence-derived numbers are unreliable, so
		// renderers must avoid arithmetic on the -1.0 sentinel.
		finding.Evidence.EvidenceInvalid = true
		deps.Logger().Warn("duration calculation failed; emitting violation with sentinel duration -1.0 and evidence_invalid=true",
			"control", ctl.ID, "asset", t.ID(), "error", durErr,
			"finding_emitted", true)
	}
	confidence := deps.confidenceCalculator().Derive(t.Stats().MaxGap(), maxUnsafe)
	if maxUnsafe > 0 {
		observation.ConfidenceBasis = evaluation.BasisCoverage
	} else {
		observation.ConfidenceBasis = evaluation.BasisPolicy
	}
	return finalizeRow(observation, evaluation.VerdictViolation, confidence), findings
}

// strategyFor returns the appropriate evaluator for ctl, with span
// carried as a per-call parameter. The span is the live control×asset
// trace span the strategy will record its decision steps into; passing
// it as a parameter (rather than storing it on the session) is what
// makes applyControl safe to invoke concurrently across controls. See
// the applyControl doc comment for the full concurrency contract.
func (s *assessmentSession) strategyFor(ctl *policy.ControlDefinition, span ports.AssessmentSpan) strategy {
	return buildStrategy(&sessionDeps{Assessor: s.assessor, span: span}, ctl)
}

// StrategyFactory constructs the appropriate strategy for a control of a
// given Type. Registered into strategyRegistry; buildStrategy looks the
// factory up by control type.
type StrategyFactory func(deps strategyDeps, ctl *policy.ControlDefinition) strategy

// strategyRegistry maps control type to its constructor. Adding a new
// control type means a new entry here — no switch case to keep in sync,
// no fallthrough to forget. Existing control types are listed in their
// declaration order; ordering is irrelevant for lookups.
var strategyRegistry = map[policy.ControlType]StrategyFactory{
	policy.TypeUnsafeState: func(deps strategyDeps, ctl *policy.ControlDefinition) strategy {
		return &unsafeStateStrategy{deps: deps, ctl: ctl}
	},
	policy.TypeUnsafeDuration: func(deps strategyDeps, ctl *policy.ControlDefinition) strategy {
		return &unsafeDurationStrategy{deps: deps, ctl: ctl}
	},
	policy.TypeUnsafeRecurrence: func(deps strategyDeps, ctl *policy.ControlDefinition) strategy {
		return &unsafeRecurrenceStrategy{deps: deps, ctl: ctl}
	},
	policy.TypePrefixExposure: func(_ strategyDeps, ctl *policy.ControlDefinition) strategy {
		return &prefixExposureStrategy{ctl: ctl}
	},
	// Marker controls reuse the unsafe-state strategy: same CEL
	// predicate evaluation against the asset's properties. The
	// downstream split into MarkerFindings vs Findings happens in
	// compileReport (see partitionFindings) — at the strategy
	// layer a marker firing is identical to a violation firing.
	policy.TypeMarker: func(deps strategyDeps, ctl *policy.ControlDefinition) strategy {
		return &unsafeStateStrategy{deps: deps, ctl: ctl}
	},
}

func buildStrategy(deps strategyDeps, ctl *policy.ControlDefinition) strategy {
	if factory, ok := strategyRegistry[ctl.Type]; ok {
		return factory(deps, ctl)
	}
	return &unsupportedStrategy{ctl: ctl}
}

// --- Duration & State Strategies ---

type unsafeStateStrategy struct {
	deps strategyDeps
	ctl  *policy.ControlDefinition
}

func (s *unsafeStateStrategy) Evaluate(t *asset.ExposureLifecycle, now time.Time, ids IdentityIndex) (evaluation.ResourceCheck, []*evaluation.Finding) {
	if s.ctl == nil || t == nil {
		// Mirrors prefixExposureStrategy: a session that handed
		// us a nil lifecycle would NPE inside newControlRow /
		// t.Asset() — surface an empty check instead so the
		// assessor's verdict count stays consistent.
		return evaluation.ResourceCheck{}, nil
	}
	observation := newControlRow(s.ctl, t)
	// unsafe_state is "this state must not be true" — not "this state
	// must not last longer than X." If the control author did NOT set
	// per-control max_unsafe_duration, fire immediately rather than
	// borrowing the global CLI fallback (default 168h). The fallback
	// is appropriate for unsafe_duration controls; applying it to
	// unsafe_state silently gave critical states (public buckets,
	// unrestricted ingress) up to a 7-day grace window where the
	// control author intended immediate detection. Per-control
	// max_unsafe_duration is still honored when explicitly declared.
	var maxUnsafe time.Duration
	if s.ctl.HasMaxUnsafeDuration() {
		maxUnsafe = s.deps.slaThresholdFor(s.ctl)
	}
	span := s.deps.currentSpan()

	span.RecordStep("predicate_evaluation", map[string]any{
		"currently_unsafe": !t.IsSecure(),
		"exposure_count":   t.History().Count(),
	}, map[string]any{
		"matched": !t.IsSecure(),
	})

	verdict, reason := t.VerdictWithReason(now, maxUnsafe)
	switch verdict {
	case asset.VerdictSecure:
		// VerdictWithReason returns ReasonSecurePredicateNotMatched
		// when the asset is not exposed and ReasonSecureWithinThreshold
		// when it is exposed but within the SLA window. Use the
		// reason to drive the trace step instead of re-querying
		// IsExposed.
		if reason == asset.ReasonSecurePredicateNotMatched {
			span.RecordStep("verdict_decision", nil, map[string]any{
				"verdict": "PASS",
				"reason":  reason,
			})
			observation.ConfidenceBasis = evaluation.BasisPolicy
			return finalizeRow(observation, evaluation.VerdictPass, evaluation.ConfidenceHigh), nil
		}
		thresholdInputs := map[string]any{
			"threshold_hours":  maxUnsafe.Hours(),
			"last_seen_unsafe": t.LastObservedAt(),
		}
		// A zero threshold means "any unsafe duration violates" — the
		// raw `0` in trace output is ambiguous (could read as "no
		// threshold configured"), so annotate the mode so operators
		// reading the trace can tell the two apart at a glance.
		if maxUnsafe == 0 {
			thresholdInputs["threshold_mode"] = "immediate"
		}
		span.RecordStep("threshold_check", thresholdInputs, map[string]any{
			"exceeds_threshold": false,
		})
		span.RecordStep("verdict_decision", nil, map[string]any{
			"verdict": "PASS",
			"reason":  reason,
		})
		// Confidence derivation divides by maxUnsafe; a zero
		// denominator is undefined. Reading the check as a domain
		// statement rather than a math guard: "no SLA threshold
		// means there's no coverage signal to hedge against, so
		// the asset reads as ConfidenceHigh by policy". The
		// earlier `maxUnsafe > 0` shape looked like a generic
		// divide-by-zero check; the named predicate makes the
		// policy intent explicit.
		hasSLA := maxUnsafe > 0
		confidence := evaluation.ConfidenceHigh
		basis := evaluation.BasisPolicy
		if hasSLA {
			confidence = s.deps.confidenceCalculator().Derive(t.Stats().MaxGap(), maxUnsafe)
			basis = evaluation.BasisCoverage
		}
		observation.ConfidenceBasis = basis
		return finalizeRow(observation, evaluation.VerdictPass, confidence), nil

	case asset.VerdictInconclusive:
		// Reason carries the lifecycle sub-state directly — log the
		// threshold-check warning when the evaluator hit the
		// degraded-arithmetic path, then mark inconclusive with the
		// already-classified reason.
		if reason == asset.ReasonInconclusiveThresholdError {
			s.deps.Logger().Warn("unsafe threshold check failed", "control", s.ctl.ID, "asset", t.ID())
		}
		observation.MarkInconclusive(reason)
		return observation, nil

	case asset.VerdictExposed:
		thresholdInputs := map[string]any{
			"threshold_hours":  maxUnsafe.Hours(),
			"last_seen_unsafe": t.LastObservedAt(),
		}
		// Mirror the VerdictSecure/ReasonSecureWithinThreshold
		// branch: a zero threshold means "any unsafe duration
		// violates" — annotate so the trace reads as
		// "immediate" rather than the ambiguous bare 0.
		if maxUnsafe == 0 {
			thresholdInputs["threshold_mode"] = "immediate"
		}
		span.RecordStep("threshold_check", thresholdInputs, map[string]any{
			"exceeds_threshold": true,
		})
		return emitViolationFinding(s.deps, s.ctl, t, maxUnsafe, now, ids, observation)
	}

	// Unreachable: Verdict returns one of the three constants above.
	// A future enum addition without a matching case would fall through
	// here; mark inconclusive rather than silently returning a zero row.
	observation.MarkInconclusive("unhandled lifecycle verdict")
	return observation, nil
}

type unsafeDurationStrategy struct {
	deps strategyDeps
	ctl  *policy.ControlDefinition
}

func (s *unsafeDurationStrategy) Evaluate(t *asset.ExposureLifecycle, now time.Time, ids IdentityIndex) (evaluation.ResourceCheck, []*evaluation.Finding) {
	if s.ctl == nil || t == nil {
		// Same nil-lifecycle guard as unsafeStateStrategy and
		// prefixExposureStrategy — newControlRow derefs t.Asset().
		return evaluation.ResourceCheck{}, nil
	}
	observation := newControlRow(s.ctl, t)
	maxUnsafe := s.deps.slaThresholdFor(s.ctl)
	span := s.deps.currentSpan()

	// For unsafe_duration controls the predicate is "duration of an
	// unsafe window exceeded the threshold" — that result is the
	// threshold_check step's `exceeds_threshold` output, not the
	// instantaneous `IsExposed` reading. Record only the inputs here
	// so the trace does not claim the control matched (or did not
	// match) before the duration check has run.
	span.RecordStep("predicate_evaluation", map[string]any{
		"currently_unsafe": t.IsExposed(),
		"exposure_count":   t.History().Count(),
	}, nil)

	// 1. Violation Check (Always takes precedence)
	exceeds, threshErr := t.ExceedsSLA(now, maxUnsafe)
	if threshErr != nil {
		s.deps.Logger().Warn("unsafe threshold check failed", "control", s.ctl.ID, "asset", t.ID(), "error", threshErr)
		observation.MarkInconclusive("threshold check error")
		return observation, nil
	}

	span.RecordStep("threshold_check", map[string]any{
		"threshold_hours": maxUnsafe.Hours(),
		"max_gap_hours":   t.Stats().MaxGap().Hours(),
	}, map[string]any{
		"exceeds_threshold": exceeds,
	})

	if exceeds {
		return emitViolationFinding(s.deps, s.ctl, t, maxUnsafe, now, ids, observation)
	}

	// A predicate that errored on every observation never proved the
	// asset safe; do not let the coverage check turn that into PASS.
	if t.NeverEvaluated() {
		observation.MarkInconclusive(asset.ReasonInconclusiveEvaluationError)
		return observation, nil
	}

	// 2. Coverage Check (Is the data sufficient to say it's a PASS?)
	// A zero threshold means any exposure violates at once (as in
	// unsafeStateStrategy): there is no window for coverage to span.
	if reason, ok := validateCoverage(s.deps, t, maxUnsafe); maxUnsafe > 0 && !ok {
		span.RecordStep("coverage_check", map[string]any{
			"min_required_span_hours": maxUnsafe.Hours(),
			"observation_span_hours":  t.Stats().CoverageSpan().Hours(),
		}, map[string]any{
			"sufficient": false,
			"reason":     reason,
		})
		observation.MarkInconclusive(reason)
		observation.ShortCoverage = true
		return observation, nil
	}

	// 3. Adequate coverage and no violation => PASS
	span.RecordStep("verdict_decision", nil, map[string]any{
		"verdict": "PASS",
		"reason":  "threshold not exceeded and observation coverage is sufficient",
	})
	confidence := s.deps.confidenceCalculator().Derive(t.Stats().MaxGap(), maxUnsafe)
	observation.ConfidenceBasis = evaluation.BasisCoverage
	return finalizeRow(observation, evaluation.VerdictPass, confidence), nil
}

// --- Recurrence Strategy ---

type unsafeRecurrenceStrategy struct {
	deps strategyDeps
	ctl  *policy.ControlDefinition
}

func (s *unsafeRecurrenceStrategy) Evaluate(t *asset.ExposureLifecycle, now time.Time, ids IdentityIndex) (evaluation.ResourceCheck, []*evaluation.Finding) {
	if s.ctl == nil || t == nil {
		// Same nil-lifecycle guard as the other duration-based
		// strategies — newControlRow derefs t.Asset().
		return evaluation.ResourceCheck{}, nil
	}
	observation := newControlRow(s.ctl, t)
	p := s.ctl.RecurrencePolicy()
	span := s.deps.currentSpan()

	if !p.Enabled() {
		// "Disabled" here means the control's params don't carry the
		// recurrence_threshold and window_days fields the policy needs to
		// run. The earlier shape returned VerdictPass, which read as
		// "we evaluated this and the asset is fine" — but in fact the
		// evaluator never executed any check. Downstream reporters
		// rolled the row up into the clean count, hiding the
		// configuration gap. VerdictSkipped is the documented "not
		// evaluated" verdict; downstream consumers (reporting, risk
		// scoring) treat it as a hole in coverage, not a clean state.
		observation.Reason = "missing recurrence parameters"
		return finalizeRow(observation, evaluation.VerdictSkipped, evaluation.ConfidenceHigh), nil
	}

	span.RecordStep("predicate_evaluation", map[string]any{
		"exposure_window_count": t.History().Count(),
		"recurrence_threshold":  p.Threshold,
		"window_days":           int(p.WindowDuration().Hours() / 24),
	}, map[string]any{
		"matched": t.IsExposed(),
	})

	// 1. Violation Check
	recurrenceViolations := EvaluateRecurrenceForControl(t, s.ctl, now, ids)
	isViolatingRecurrencePolicy := len(recurrenceViolations) > 0
	if isViolatingRecurrencePolicy {
		// CreateRecurrenceFinding intentionally omits TemporalRisk
		// (recurrence findings are count-based, not duration-based),
		// but the renderers still expect the field populated for
		// consistent output across all violation kinds. Compute it
		// here so the recurrence branch matches the duration-strategy
		// shape without routing through emitViolationFinding (which
		// is wired for duration-style construction).
		summary := t.FormatExposureSummary(s.ctl.MaxUnsafeDuration(), now)
		// Attach predicate evidence so a recurrence that fired only
		// because a field was not collected is classified
		// INDETERMINATE (FieldAbsent) rather than as a confirmed
		// violation. Duration findings get this from
		// CreateDurationFinding; recurrence findings had none.
		evalCtx := policy.NewAssetEvalContext(t.Asset(), s.ctl.Params, s.deps.PredicateParser(), ids.At(t.LastObservedAt())...)
		misconfigs := policy.ExtractMisconfigurations(&s.ctl.UnsafePredicate, evalCtx)
		for i := range recurrenceViolations {
			if recurrenceViolations[i] != nil {
				recurrenceViolations[i].Evidence.TemporalRisk = summary
				recurrenceViolations[i].Evidence.Misconfigurations = misconfigs
			}
		}
		span.RecordStep("recurrence_check", nil, map[string]any{
			"exceeds_limit": true,
			"finding_count": len(recurrenceViolations),
		})
		confidence := s.deps.confidenceCalculator().Derive(t.Stats().MaxGap(), p.WindowDuration())
		observation.ConfidenceBasis = evaluation.BasisCoverage
		return finalizeRow(observation, evaluation.VerdictViolation, confidence), recurrenceViolations
	}

	// A predicate that errored on every observation never proved the
	// asset safe; do not let the coverage check turn that into PASS.
	if t.NeverEvaluated() {
		observation.MarkInconclusive(asset.ReasonInconclusiveEvaluationError)
		return observation, nil
	}

	// 2. Coverage Check
	//
	// Mirrors unsafeDurationStrategy: pass MaxAllowedGap so the
	// validator emits INCONCLUSIVE when snapshots have a hole big
	// enough to hide a recurrence. Without it, a recurrence
	// control would PASS on a sparse snapshot history that
	// could legitimately be missing several recurrence windows
	// inside the gap, producing a false-clean verdict.
	if reason, ok := validateCoverage(s.deps, t, p.WindowDuration()); !ok {
		span.RecordStep("coverage_check", nil, map[string]any{
			"sufficient": false,
			"reason":     reason,
		})
		observation.MarkInconclusive(reason)
		return observation, nil
	}

	span.RecordStep("verdict_decision", nil, map[string]any{
		"verdict": "PASS",
		"reason":  "recurrence count within limit and coverage is sufficient",
	})
	confidence := s.deps.confidenceCalculator().Derive(t.Stats().MaxGap(), p.WindowDuration())
	observation.ConfidenceBasis = evaluation.BasisCoverage
	return finalizeRow(observation, evaluation.VerdictPass, confidence), nil
}

// --- Specialized Strategies ---

type prefixExposureStrategy struct {
	ctl *policy.ControlDefinition
}

func (s *prefixExposureStrategy) Evaluate(t *asset.ExposureLifecycle, _ time.Time, _ IdentityIndex) (evaluation.ResourceCheck, []*evaluation.Finding) {
	// Nil guards mirror unsafeStateStrategy / unsafeDurationStrategy /
	// unsafeRecurrenceStrategy: a hand-built session that forgot to
	// wire the control or lifecycle would otherwise NPE inside
	// EvaluatePrefixExposureForRow on the first ctl.Params /
	// t.Asset() deref. Surfacing as an empty check keeps the
	// assessor's verdict count consistent with the (zero) findings.
	if s.ctl == nil || t == nil {
		return evaluation.ResourceCheck{}, nil
	}
	// EvaluatePrefixExposureForRow returns the pool-borrowed *Finding
	// pointers directly (like the other strategies), so they can flow
	// straight to the collector and back to findingPool via ReturnFindings.
	// The previous wrapInPointers step took addresses into a value slice,
	// which orphaned the pool pointers and fed slice-backing addresses into
	// the pool — a sync.Pool contract violation (see findingPool).
	return EvaluatePrefixExposureForRow(t, s.ctl)
}

type unsupportedStrategy struct {
	ctl *policy.ControlDefinition
}

func (s *unsupportedStrategy) Evaluate(t *asset.ExposureLifecycle, _ time.Time, _ IdentityIndex) (evaluation.ResourceCheck, []*evaluation.Finding) {
	if s.ctl == nil {
		return evaluation.ResourceCheck{}, nil
	}
	observation := newControlRow(s.ctl, t)
	observation.Reason = "type not evaluatable: " + s.ctl.Type.String()
	return finalizeRow(observation, evaluation.VerdictSkipped, evaluation.ConfidenceHigh), nil
}

// --- Internal Helpers ---

func newControlRow(ctl *policy.ControlDefinition, t *asset.ExposureLifecycle) evaluation.ResourceCheck {
	// nil ctl: every Evaluate path passes a control owned by its
	// strategy struct, but a future caller (test scaffold, future
	// strategy refactor) could legitimately pass nil. Returning a
	// zero ResourceCheck is the safest no-information answer; the
	// downstream collector treats an empty ControlID as a skip.
	if ctl == nil {
		return evaluation.ResourceCheck{}
	}
	if t == nil {
		return evaluation.ResourceCheck{ControlID: ctl.ID}
	}
	resType := t.Asset().Type
	return evaluation.ResourceCheck{
		ControlID:   ctl.ID,
		AssetID:     t.ID(),
		AssetType:   resType,
		AssetDomain: resType.Domain(),
	}
}

func finalizeRow(r evaluation.ResourceCheck, d evaluation.Verdict, c evaluation.ConfidenceLevel) evaluation.ResourceCheck {
	r.Verdict = d
	r.Confidence = c
	return r
}
