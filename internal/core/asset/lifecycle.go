package asset

import (
	"errors"
	"fmt"
	"math"
	"time"
)

// ExposureLifecycle tracks the security state transitions of an asset across observations.
// It records when an asset first became non-compliant, when it was last observed
// in that state, and maintains a history of resolved windows for dwell-time analysis.
type ExposureLifecycle struct {
	id    ID
	asset Asset

	activeWindow   *ExposureWindow
	lastObservedAt time.Time

	history ExposureHistory
	stats   ObservationStats

	// hasClampedWindow becomes true the first time any window in the
	// lifecycle's history was clamped to zero duration because the
	// resolver-supplied time was earlier than the open time
	// (out-of-order snapshots, clock skew), or closed at the instant it
	// opened (equal timestamps). Sticky, but it makes the verdict
	// inconclusive only until a new window opens after lastClampAt.
	hasClampedWindow bool
	// lastClampAt is the latest time a clamped window covered. A window
	// opened after it is unaffected: duration math reads only the
	// active window, so the clamp no longer makes the verdict
	// unreliable once a later exposure is open.
	lastClampAt time.Time

	// evaluated is true once any observation produced a real answer
	// (RecordCheck). evalFailed is true once any observation errored
	// (RecordInconclusive). A lifecycle with evalFailed && !evaluated
	// never proved the asset safe, so its verdict is Inconclusive.
	evaluated  bool
	evalFailed bool
}

// clampAffectsVerdict reports whether a clamped window still makes the
// verdict unreliable: true unless an exposure window opened after the
// last clamp, in which case duration math uses that sound window.
func (l *ExposureLifecycle) clampAffectsVerdict() bool {
	if !l.hasClampedWindow {
		return false
	}
	return l.activeWindow == nil || !l.activeWindow.OpenedAt().After(l.lastClampAt)
}

// HasClampedWindow reports whether any window in this lifecycle was
// clamped to zero duration during Resolve. Engine callers branch on
// this to mark the resulting ResourceCheck inconclusive — the
// clamped window's "zero dwell" reading would otherwise feed
// duration math as if no exposure had occurred.
func (l *ExposureLifecycle) HasClampedWindow() bool {
	return l.hasClampedWindow
}

// ErrEmptyAssetID is returned by NewExposureLifecycle when the input
// Asset has an empty ID. Callers should log the offending observation
// and skip the asset rather than abort the whole evaluation, since a
// single malformed snapshot row should not invalidate the entire run.
var ErrEmptyAssetID = errors.New("asset ID must be non-empty")

// NewExposureLifecycle constructs a new lifecycle tracker for a cloud
// asset. Returns ErrEmptyAssetID when the asset ID is empty — the
// earlier shape panicked, which aborted the entire assessment if a
// single malformed observation slipped past upstream validation.
// Returning an error lets the lifecycle builder skip just the bad
// row and continue processing the rest of the snapshot.
func NewExposureLifecycle(a Asset) (*ExposureLifecycle, error) {
	if a.ID.IsEmpty() {
		return nil, ErrEmptyAssetID
	}
	return &ExposureLifecycle{
		id:    a.ID,
		asset: a,
	}, nil
}

// ID returns the asset ID this lifecycle tracks. Read-only: the ID is set once
// at construction (NewExposureLifecycle / SetAsset enforce non-empty) and never
// mutated afterward, so exposing it through a getter rather than a settable
// field keeps the non-empty-ID invariant checkContracts guards from being
// broken by external assignment.
func (l *ExposureLifecycle) ID() ID {
	return l.id
}

// Asset returns the latest observed state of the cloud asset.
func (l *ExposureLifecycle) Asset() Asset {
	return l.asset
}

// SetAsset updates the lifecycle with the most recent asset metadata.
//
// Returns ErrEmptyAssetID when the resulting lifecycle ID would be
// empty (the lifecycle had no ID and the incoming asset has no ID).
// The earlier shape called checkContracts() which panicked on the
// same condition; callers (currently engine/lifecycles.go) can now
// surface the failure via a normal error path, matching the
// error-returning style of NewExposureLifecycle.
func (l *ExposureLifecycle) SetAsset(a Asset) error {
	newID := l.id
	if newID.IsEmpty() {
		newID = a.ID
	}
	if newID.IsEmpty() {
		return ErrEmptyAssetID
	}
	l.id = newID
	l.asset = a
	return nil
}

// Stats returns continuity and frequency metrics for this asset.
func (l *ExposureLifecycle) Stats() ObservationStats {
	return l.stats
}

// History returns a record of all previously resolved exposure windows.
func (l *ExposureLifecycle) History() ExposureHistory {
	return l.history
}

// RecordCheck updates the lifecycle based on a new observation result.
// It handles the transitions between compliant and non-compliant states.
//
// Returns ErrEmptyAssetID when the lifecycle's ID has been cleared
// (a malformed observation row reached the lifecycle layer despite
// upstream validation). The earlier shape panicked from
// checkContracts(), which aborted the entire assessment on a single
// bad row; surfacing the failure as an error lets callers in
// engine/lifecycles.go log + skip the offending lifecycle and keep
// the rest of the assessment running.
func (l *ExposureLifecycle) RecordCheck(t time.Time, isExposed bool) error {
	if t.IsZero() {
		return ErrZeroTimestamp
	}

	if err := l.stats.RecordObservation(t); err != nil {
		return err
	}
	l.evaluated = true
	if isExposed {
		l.handleExposed(t)
	} else {
		l.handleSecure(t)
	}
	return l.checkContracts()
}

// RecordInconclusive records that an evaluation was attempted but the
// result was inconclusive (e.g., CEL evaluation error). Updates
// lastObservedAt so the lifecycle knows the asset was observed, but
// does NOT modify the exposure state — UnsafeSince and activeWindow are
// preserved. This prevents an inconclusive check from resetting the SLA clock.
func (l *ExposureLifecycle) RecordInconclusive(t time.Time) error {
	if t.IsZero() {
		return ErrZeroTimestamp
	}
	if err := l.stats.RecordObservation(t); err != nil {
		return err
	}
	l.evalFailed = true
	if t.After(l.lastObservedAt) || l.lastObservedAt.IsZero() {
		l.lastObservedAt = t
	}
	return nil
}

// IsSecure reports whether the asset is currently in a compliant state.
func (l *ExposureLifecycle) IsSecure() bool {
	return l.activeWindow == nil
}

// IsExposed reports whether the asset is currently in a non-compliant state.
func (l *ExposureLifecycle) IsExposed() bool {
	return l.activeWindow != nil
}

// FirstExposedAt returns the timestamp when the current exposure window opened.
func (l *ExposureLifecycle) FirstExposedAt() time.Time {
	if l.activeWindow == nil {
		return time.Time{}
	}
	return l.activeWindow.OpenedAt()
}

// LastObservedAt returns the most recent timestamp where the asset was observed.
func (l *ExposureLifecycle) LastObservedAt() time.Time {
	return l.lastObservedAt
}

// HasExposureTimestamps reports whether both FirstExposedAt and LastObservedAt are set.
func (l *ExposureLifecycle) HasExposureTimestamps() bool {
	return !l.FirstExposedAt().IsZero() && !l.lastObservedAt.IsZero()
}

// MissingExposureTimestamps reports whether either FirstExposedAt or LastObservedAt is unset.
func (l *ExposureLifecycle) MissingExposureTimestamps() bool {
	return !l.HasExposureTimestamps()
}

// HasActiveWindow reports whether the asset is currently in an active
// exposure window with a recorded start time.
func (l *ExposureLifecycle) HasActiveWindow() bool {
	return l.activeWindow != nil && l.activeWindow.IsActive()
}

func (l *ExposureLifecycle) handleExposed(t time.Time) {
	if l.activeWindow == nil {
		window := NewActiveWindow(t)
		l.activeWindow = &window
	}
	if t.After(l.lastObservedAt) || l.lastObservedAt.IsZero() {
		l.lastObservedAt = t
	}
}

func (l *ExposureLifecycle) handleSecure(at time.Time) {
	// lastObservedAt records when the asset was last seen, regardless
	// of compliance state. The previous shape only advanced it on
	// exposed observations, so a long secure run made LastObservedAt
	// look stale (frozen at the last unsafe observation), and downstream
	// freshness/staleness checks misread the asset as not-recently-
	// observed. Update unconditionally before any early return.
	if !at.IsZero() && (at.After(l.lastObservedAt) || l.lastObservedAt.IsZero()) {
		l.lastObservedAt = at
	}

	if l.activeWindow == nil {
		return
	}

	resolveAt := l.resolveTimestamp(at)
	if resolveAt.IsZero() {
		// No usable resolution timestamp — leave the active window open
		// rather than recording a degenerate zero-duration window that
		// would corrupt downstream dwell-time analysis.
		return
	}
	resolved := l.activeWindow.Resolve(resolveAt)
	// A clamped window (resolveAt landed earlier than openedAt — clock
	// skew or a snapshot reorder) is recorded on the lifecycle so the
	// engine can mark the verdict inconclusive instead of silently
	// using the zero-dwell window for downstream duration math.
	clamped := resolved.WasClamped()
	// A non-clamped zero-duration window (resolveAt == openedAt) is
	// also unreliable for dwell-time math: same observation caught
	// the asset both unsafe and safe, which usually means flapping
	// state mid-observation or extractor-side ordering noise, not a
	// genuine "exposure for zero seconds." Mark it so coverage
	// validators can tell apart "exposure was real but resolved
	// instantly" (questionable) from the typical multi-observation
	// resolution where dwell time is meaningful.
	if resolved.OpenedAt().Equal(resolved.ResolvedAt()) {
		clamped = true
	}
	if clamped {
		l.hasClampedWindow = true
		end := resolved.OpenedAt()
		if resolved.ResolvedAt().After(end) {
			end = resolved.ResolvedAt()
		}
		if end.After(l.lastClampAt) {
			l.lastClampAt = end
		}
	}
	l.history.Record(resolved)
	l.activeWindow = nil
}

func (l *ExposureLifecycle) resolveTimestamp(at time.Time) time.Time {
	// Prefer the secure-observation time itself: that is when the
	// asset returned to a compliant state, per ExposureWindow.ResolvedAt
	// docs. Falling back to lastObservedAt (the previous unsafe observation)
	// would close the window at the last unsafe observation instead of the
	// secure observation, undercounting dwell time by one observation interval.
	if !at.IsZero() {
		return at
	}
	if !l.lastObservedAt.IsZero() {
		return l.lastObservedAt
	}
	if l.activeWindow != nil {
		return l.activeWindow.OpenedAt()
	}
	return time.Time{}
}

// ExposureDuration calculates how long the asset has been non-compliant.
func (l *ExposureLifecycle) ExposureDuration(now time.Time) (time.Duration, error) {
	if !l.HasActiveWindow() {
		return 0, nil
	}
	if now.IsZero() {
		return 0, fmt.Errorf("exposure duration: 'now' is the zero time, which precedes any real window start (%s)", l.activeWindow.OpenedAt().Format(time.RFC3339))
	}
	if now.Before(l.activeWindow.OpenedAt()) {
		return 0, fmt.Errorf("exposure duration: 'now' (%s) must not be before window start (%s)", now.Format(time.RFC3339), l.activeWindow.OpenedAt().Format(time.RFC3339))
	}
	return now.Sub(l.activeWindow.OpenedAt()), nil
}

// Verdict is the asset-level exposure outcome derived purely from
// lifecycle state. Engine strategies map this to evaluation.Verdict
// when no control-type-specific logic intervenes (the unsafe_state
// strategy in particular is a direct mapping). Keeping the decision
// on the type that owns the lifecycle facts avoids the four-way
// boolean stitching that callers used to do (IsExposed +
// HasClampedWindow + MissingExposureTimestamps + HasActiveWindow).
type Verdict int

// VerdictSecure / VerdictExposed / VerdictInconclusive enumerate the
// possible outcomes of ExposureLifecycle.Verdict.
const (
	VerdictSecure Verdict = iota
	VerdictExposed
	VerdictInconclusive
)

// String implements fmt.Stringer so the Verdict shows up legibly in
// log fields and trace step output.
func (v Verdict) String() string {
	switch v {
	case VerdictSecure:
		return "Secure"
	case VerdictExposed:
		return "Exposed"
	case VerdictInconclusive:
		return "Inconclusive"
	default:
		return "Unknown"
	}
}

// Verdict reason vocabulary. Each constant captures the lifecycle
// sub-state that produced the matching Verdict so engine strategies
// can render the right diagnostic message without re-querying the
// lifecycle. Used by VerdictWithReason.
const (
	ReasonSecurePredicateNotMatched     = "the unsafe condition does not hold"
	ReasonSecureWithinThreshold         = "the unsafe condition holds, but not for longer than the time limit"
	ReasonExposedThresholdExceeded      = "exposure exceeds the SLA threshold"
	ReasonInconclusiveMissingTimestamps = "missing timestamps"
	ReasonInconclusiveClampedWindow     = "clamped exposure window — duration math unreliable"
	ReasonInconclusiveThresholdError    = "threshold check error"
	ReasonInconclusiveEvaluationError   = "predicate could not be evaluated on any observation"
)

// NeverEvaluated reports whether every observation of this asset
// errored, so no snapshot ever answered the predicate.
func (l *ExposureLifecycle) NeverEvaluated() bool {
	return l.evalFailed && !l.evaluated
}

// Verdict returns the asset's exposure verdict at `now` against
// `threshold`. The evaluation order is:
//
//  1. A clamped window in the lifecycle history makes duration math
//     unreliable, and a predicate that errored on every observation
//     never proved the asset safe — both Inconclusive.
//  2. A non-exposed asset is Secure.
//  3. Exposed assets without timestamps are Inconclusive (the strategy
//     cannot say how long the asset has been unsafe).
//  4. ExceedsSLA(now, threshold) errors are Inconclusive.
//  5. ExceedsSLA == true is Exposed; anything else is Secure (within
//     threshold or no active window).
//
// This is a lifecycle-only decision; control-type-specific behaviour
// (recurrence, coverage validity, exempted assets, exception filtering)
// still layers on top in the engine.
func (l *ExposureLifecycle) Verdict(now time.Time, threshold time.Duration) Verdict {
	v, _ := l.VerdictWithReason(now, threshold)
	return v
}

// VerdictWithReason returns the lifecycle's verdict alongside the
// human-readable reason describing the sub-state that produced it.
// Strategies (engine.unsafeStateStrategy) consume the second return
// to render the diagnostic step instead of re-querying IsExposed /
// MissingExposureTimestamps / HasClampedWindow after the verdict has
// already classified the lifecycle.
func (l *ExposureLifecycle) VerdictWithReason(now time.Time, threshold time.Duration) (Verdict, string) {
	if l.clampAffectsVerdict() {
		return VerdictInconclusive, ReasonInconclusiveClampedWindow
	}
	if l.NeverEvaluated() {
		return VerdictInconclusive, ReasonInconclusiveEvaluationError
	}
	if !l.IsExposed() {
		return VerdictSecure, ReasonSecurePredicateNotMatched
	}
	if l.MissingExposureTimestamps() {
		return VerdictInconclusive, ReasonInconclusiveMissingTimestamps
	}
	exceeds, err := l.ExceedsSLA(now, threshold)
	if err != nil {
		return VerdictInconclusive, ReasonInconclusiveThresholdError
	}
	if exceeds {
		return VerdictExposed, ReasonExposedThresholdExceeded
	}
	return VerdictSecure, ReasonSecureWithinThreshold
}

// DriftFacts returns the raw drift-pattern classification and the
// total exposure-window count for this lifecycle. The values are
// returned as a plain string + int so the asset package does not
// have to import internal/core/evaluation's typed DriftPattern /
// PostureDrift wrappers — evaluation.ComputePostureDrift wraps
// these into the typed shape. Returns ("", 0) when the lifecycle
// is currently secure (no active exposure to classify).
//
// The pattern values match evaluation.DriftPattern's wire vocabulary
// ("persistent", "degraded", "intermittent"). Centralising the
// classification on the type that owns the lifecycle facts means
// callers stop stitching IsSecure + HasActiveWindow + Stats +
// FirstExposedAt at every site.
func (l *ExposureLifecycle) DriftFacts() (pattern string, windows int) {
	if l == nil || l.IsSecure() {
		return "", 0
	}
	closedCount := l.History().Count()
	windows = closedCount + 1
	switch {
	case closedCount > 0:
		// Closed exposure windows in history mean the asset toggled
		// between safe and unsafe at least once.
		pattern = "intermittent"
	case l.HasActiveWindow() && l.Stats().HasFirstObservation():
		// Asset was safe at the start of its known history if the
		// first exposure landed after the first observation.
		if l.FirstExposedAt().After(l.Stats().FirstSeenAt()) {
			pattern = "degraded"
		} else {
			pattern = "persistent"
		}
	default:
		pattern = "persistent"
	}
	return pattern, windows
}

// ExceedsSLA reports whether the asset has been exposed long enough to
// breach the configured threshold. Comparison rules:
//
//  1. threshold == 0 ("zero tolerance"): any active exposure window
//     breaches immediately. The previous strict-greater rule made the
//     first observation that opened a window read d == 0, which never
//     exceeded a zero threshold, so the strictest possible SLA was
//     paradoxically the most lenient at the first detection.
//     A no-active-window asset still does not breach: never-exposed
//     assets cannot violate any SLA.
//  2. threshold > 0: strict-greater. Tests in internal/core/enginetest
//     assert exposure of exactly the threshold is within bounds (e.g.
//     48h with a 48h SLA must not violate); only durations that exceed
//     the threshold are violations.
func (l *ExposureLifecycle) ExceedsSLA(now time.Time, threshold time.Duration) (bool, error) {
	d, err := l.ExposureDuration(now)
	if err != nil {
		return false, err
	}
	if threshold == 0 {
		return l.HasActiveWindow(), nil
	}
	return d > threshold, nil
}

// FormatExposureSummary provides a human-readable string for CLI output.
func (l *ExposureLifecycle) FormatExposureSummary(threshold time.Duration, now time.Time) string {
	if !l.HasActiveWindow() {
		return "Asset is currently in a compliant state."
	}

	d, dErr := l.ExposureDuration(now)
	if dErr != nil {
		return fmt.Sprintf(
			"Asset non-compliant (duration unavailable). Exposed since %s.",
			l.FirstExposedAt().Format(time.RFC3339))
	}
	return fmt.Sprintf(
		"Asset non-compliant for %d hours (SLA: %d hours). Exposed since %s.",
		int(math.Round(d.Hours())),
		int(math.Round(threshold.Hours())),
		l.FirstExposedAt().Format(time.RFC3339),
	)
}

// checkContracts surfaces lifecycle-invariant violations as errors
// rather than panicking. The earlier shape panicked on an empty ID,
// which aborted the entire assessment when a single malformed
// observation row slipped past upstream validation; returning
// ErrEmptyAssetID lets the engine skip the offending lifecycle and
// keep processing the rest of the snapshot.
func (l *ExposureLifecycle) checkContracts() error {
	if l.id.IsEmpty() {
		return ErrEmptyAssetID
	}
	return nil
}
