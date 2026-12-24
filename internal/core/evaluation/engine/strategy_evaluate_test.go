package engine

import (
	"slices"
	"testing"
	"time"

	"github.com/sufield/stave/internal/core/asset"
	policy "github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/internal/core/evaluation"
	"github.com/sufield/stave/internal/core/kernel"
	"github.com/sufield/stave/internal/core/ports"
)

// ---------------------------------------------------------------------------
// Test helpers
// ---------------------------------------------------------------------------

func buildLifecycle(t *testing.T, observations []struct {
	at     time.Time
	unsafe bool
}) *asset.ExposureLifecycle {
	t.Helper()
	a := asset.Asset{ID: "bucket-1", Type: kernel.AssetType("s3_bucket")}
	tl, _ := asset.NewExposureLifecycle(a)
	for _, obs := range observations {
		if err := tl.RecordCheck(obs.at, obs.unsafe); err != nil {
			t.Fatalf("RecordObservation(%v, %v): %v", obs.at, obs.unsafe, err)
		}
	}
	return tl
}

func testAssessor(maxUnsafe time.Duration, now time.Time) *Assessor {
	return &Assessor{
		governance: GovernanceConfig{slaThreshold: maxUnsafe},
		clock:      ports.FixedClock(now),
	}
}

func testControl(id string, ctlType policy.ControlType) *policy.ControlDefinition {
	ctl := &policy.ControlDefinition{
		ID:   kernel.ControlID(id),
		Name: id,
		Type: ctlType,
	}
	return ctl
}

// ---------------------------------------------------------------------------
// unsafeStateStrategy
// ---------------------------------------------------------------------------

func TestUnsafeStateStrategy_SafeAsset(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	now := base.Add(2 * time.Hour)

	tl := buildLifecycle(t, []struct {
		at     time.Time
		unsafe bool
	}{
		{base, false},
		{base.Add(time.Hour), false},
	})

	s := &unsafeStateStrategy{
		deps: testAssessor(4*time.Hour, now),
		ctl:  testControl("CTL.STATE.001", policy.TypeUnsafeState),
	}

	row, findings := s.Evaluate(tl, now, IdentityIndex{})
	if row.Verdict != evaluation.VerdictPass {
		t.Fatalf("expected Pass, got %v", row.Verdict)
	}
	if len(findings) != 0 {
		t.Fatalf("expected 0 findings, got %d", len(findings))
	}
}

func TestUnsafeStateStrategy_UnsafeExceedsThreshold(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	now := base.Add(6 * time.Hour)

	tl := buildLifecycle(t, []struct {
		at     time.Time
		unsafe bool
	}{
		{base, true},
		{base.Add(time.Hour), true},
	})

	s := &unsafeStateStrategy{
		deps: testAssessor(4*time.Hour, now),
		ctl:  testControl("CTL.STATE.001", policy.TypeUnsafeState),
	}

	row, findings := s.Evaluate(tl, now, IdentityIndex{})
	if row.Verdict != evaluation.VerdictViolation {
		t.Fatalf("expected Violation, got %v", row.Verdict)
	}
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(findings))
	}
}

func TestUnsafeStateStrategy_FiresImmediatelyWithoutPerControlSLA(t *testing.T) {
	// unsafe_state controls without an explicit per-control
	// max_unsafe_duration must fire immediately on the first
	// observation. The global CLI fallback is reserved for
	// unsafe_duration controls; applying it to unsafe_state
	// silently gives critical states (public buckets,
	// unrestricted ingress) up to a 7-day grace window.
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	now := base.Add(2 * time.Hour)

	tl := buildLifecycle(t, []struct {
		at     time.Time
		unsafe bool
	}{
		{base, true},
		{base.Add(time.Hour), true},
	})

	s := &unsafeStateStrategy{
		deps: testAssessor(4*time.Hour, now),
		ctl:  testControl("CTL.STATE.001", policy.TypeUnsafeState),
	}

	row, findings := s.Evaluate(tl, now, IdentityIndex{})
	if row.Verdict != evaluation.VerdictViolation {
		t.Fatalf("expected VIOLATION (unsafe_state without per-control SLA fires immediately), got %v", row.Verdict)
	}
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(findings))
	}
}

// ---------------------------------------------------------------------------
// unsafeDurationStrategy
// ---------------------------------------------------------------------------

func TestUnsafeDurationStrategy_SafeAsset(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	now := base.Add(24 * time.Hour)

	tl := buildLifecycle(t, []struct {
		at     time.Time
		unsafe bool
	}{
		{base, false},
		{base.Add(6 * time.Hour), false},
		{base.Add(12 * time.Hour), false},
	})

	s := &unsafeDurationStrategy{
		deps: testAssessor(6*time.Hour, now), // 6h gaps: within the window
		ctl:  testControl("CTL.DUR.001", policy.TypeUnsafeDuration),
	}

	row, findings := s.Evaluate(tl, now, IdentityIndex{})
	if row.Verdict != evaluation.VerdictPass {
		t.Fatalf("expected Pass, got %v", row.Verdict)
	}
	if len(findings) != 0 {
		t.Fatalf("expected 0 findings, got %d", len(findings))
	}
}

func TestUnsafeDurationStrategy_ViolationExceedsThreshold(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	now := base.Add(6 * time.Hour)

	tl := buildLifecycle(t, []struct {
		at     time.Time
		unsafe bool
	}{
		{base, true},
		{base.Add(time.Hour), true},
	})

	s := &unsafeDurationStrategy{
		deps: testAssessor(4*time.Hour, now),
		ctl:  testControl("CTL.DUR.001", policy.TypeUnsafeDuration),
	}

	row, findings := s.Evaluate(tl, now, IdentityIndex{})
	if row.Verdict != evaluation.VerdictViolation {
		t.Fatalf("expected Violation, got %v", row.Verdict)
	}
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(findings))
	}
}

func TestUnsafeDurationStrategy_InconclusiveInsufficientCoverage(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	now := base.Add(time.Hour)

	// Single observation — not enough span for the 168h threshold
	tl := buildLifecycle(t, []struct {
		at     time.Time
		unsafe bool
	}{
		{base, false},
	})

	s := &unsafeDurationStrategy{
		deps: testAssessor(168*time.Hour, now),
		ctl:  testControl("CTL.DUR.001", policy.TypeUnsafeDuration),
	}

	row, findings := s.Evaluate(tl, now, IdentityIndex{})
	if row.Verdict != evaluation.VerdictInconclusive {
		t.Fatalf("expected Inconclusive (insufficient coverage), got %v", row.Verdict)
	}
	if len(findings) != 0 {
		t.Fatalf("expected 0 findings for inconclusive, got %d", len(findings))
	}
}

func TestUnsafeDurationStrategy_SafeWithAdequateCoverage(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	now := base.Add(6 * time.Hour)

	// 3 safe observations spread over 5 hours — exceeds 4h threshold
	tl := buildLifecycle(t, []struct {
		at     time.Time
		unsafe bool
	}{
		{base, false},
		{base.Add(2 * time.Hour), false},
		{base.Add(5 * time.Hour), false},
	})

	s := &unsafeDurationStrategy{
		deps: testAssessor(4*time.Hour, now),
		ctl:  testControl("CTL.DUR.001", policy.TypeUnsafeDuration),
	}

	row, findings := s.Evaluate(tl, now, IdentityIndex{})
	if row.Verdict != evaluation.VerdictPass {
		t.Fatalf("expected Pass with adequate coverage, got %v", row.Verdict)
	}
	if len(findings) != 0 {
		t.Fatalf("expected 0 findings, got %d", len(findings))
	}
}

// ---------------------------------------------------------------------------
// unsafeRecurrenceStrategy
// ---------------------------------------------------------------------------

func TestUnsafeRecurrenceStrategy_DisabledPolicy(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	now := base.Add(time.Hour)

	tl := buildLifecycle(t, []struct {
		at     time.Time
		unsafe bool
	}{
		{base, false},
	})

	// Control without recurrence parameters → policy not enabled
	ctl := testControl("CTL.REC.001", policy.TypeUnsafeRecurrence)

	s := &unsafeRecurrenceStrategy{
		deps: testAssessor(4*time.Hour, now),
		ctl:  ctl,
	}

	row, findings := s.Evaluate(tl, now, IdentityIndex{})
	// Disabled recurrence reports VerdictSkipped, not Pass. Pass
	// would have been read as "evaluated and clean", but the
	// evaluator never ran any check; coverage reporters need the
	// "not evaluated" signal so configuration gaps surface.
	if row.Verdict != evaluation.VerdictSkipped {
		t.Fatalf("expected Skipped (disabled recurrence), got %v", row.Verdict)
	}
	if row.Reason != "missing recurrence parameters" {
		t.Errorf("expected reason 'missing recurrence parameters', got %q", row.Reason)
	}
	if len(findings) != 0 {
		t.Fatalf("expected 0 findings, got %d", len(findings))
	}
}

func TestUnsafeRecurrenceStrategy_InsufficientCoverage(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	now := base.Add(time.Hour)

	// Single safe observation — coverage span (0) is less than the
	// 7-day recurrence window, so the strategy must downgrade to
	// INCONCLUSIVE and MarkInconclusive on the observation.
	tl := buildLifecycle(t, []struct {
		at     time.Time
		unsafe bool
	}{
		{base, false},
	})

	ctl := testControl("CTL.REC.001", policy.TypeUnsafeRecurrence)
	ctl.Params = policy.NewParams(map[string]any{
		"recurrence_threshold": 3,
		"window_days":          7,
	})
	if err := ctl.Prepare(); err != nil {
		t.Fatalf("Prepare: %v", err)
	}

	span := &recordingSpan{}
	deps := &stubDeps{
		Assessor: testAssessor(168*time.Hour, now),
		span:     span,
	}

	s := &unsafeRecurrenceStrategy{deps: deps, ctl: ctl}

	row, findings := s.Evaluate(tl, now, IdentityIndex{})
	if row.Verdict != evaluation.VerdictInconclusive {
		t.Fatalf("expected Inconclusive (insufficient coverage), got %v", row.Verdict)
	}
	if row.Reason == "" {
		t.Fatal("expected non-empty reason for insufficient coverage")
	}
	if len(findings) != 0 {
		t.Fatalf("expected 0 findings, got %d", len(findings))
	}

	// Verify the strategy recorded the coverage_check trace step.
	found := slices.Contains(span.steps, "coverage_check")
	if !found {
		t.Fatal("expected coverage_check trace step to be recorded")
	}
}

// recordingSpan captures step names for assertion.
type recordingSpan struct {
	steps []string
}

func (s *recordingSpan) RecordStep(name string, _ any, _ any) { s.steps = append(s.steps, name) }
func (s *recordingSpan) SetVerdict(string, string)            {}
func (s *recordingSpan) SetFindingID(string)                  {}
func (s *recordingSpan) End()                                 {}

// stubDeps wraps an Assessor but returns a custom span.
type stubDeps struct {
	*Assessor
	span ports.AssessmentSpan
}

func (d *stubDeps) currentSpan() ports.AssessmentSpan { return d.span }

// ---------------------------------------------------------------------------
// unsupportedStrategy
// ---------------------------------------------------------------------------

func TestUnsupportedStrategy_ReturnsSkipped(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	now := base.Add(time.Hour)

	tl := buildLifecycle(t, []struct {
		at     time.Time
		unsafe bool
	}{
		{base, false},
	})

	ctl := testControl("CTL.AUTH.001", policy.TypeUnknown)
	s := &unsupportedStrategy{ctl: ctl}

	row, findings := s.Evaluate(tl, now, IdentityIndex{})
	if row.Verdict != evaluation.VerdictSkipped {
		t.Fatalf("expected Skipped, got %v", row.Verdict)
	}
	if len(findings) != 0 {
		t.Fatalf("expected 0 findings, got %d", len(findings))
	}
	if row.Reason == "" {
		t.Fatal("expected non-empty reason for unsupported strategy")
	}
}

// ---------------------------------------------------------------------------
// wrapInPointers
// ---------------------------------------------------------------------------

func TestWrapInPointers_Empty(t *testing.T) {
	result := wrapInPointers(nil)
	if result != nil {
		t.Fatalf("expected nil for empty input, got %v", result)
	}
}

func TestConfidenceBasis_PolicyForZeroThreshold(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	now := base.Add(2 * time.Hour)
	tl := buildLifecycle(t, []struct {
		at     time.Time
		unsafe bool
	}{
		{base, false},
	})

	s := &unsafeStateStrategy{
		deps: testAssessor(0, now),
		ctl:  testControl("CTL.STATE.001", policy.TypeUnsafeState),
	}
	row, _ := s.Evaluate(tl, now, IdentityIndex{})
	if row.ConfidenceBasis != evaluation.BasisPolicy {
		t.Fatalf("zero-threshold PASS: expected basis %q, got %q", evaluation.BasisPolicy, row.ConfidenceBasis)
	}
}

func TestConfidenceBasis_CoverageForDuration(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	now := base.Add(24 * time.Hour)
	tl := buildLifecycle(t, []struct {
		at     time.Time
		unsafe bool
	}{
		{base, false},
		{base.Add(6 * time.Hour), false},
		{base.Add(12 * time.Hour), false},
	})

	s := &unsafeDurationStrategy{
		deps: testAssessor(6*time.Hour, now), // 6h gaps: within the window
		ctl:  testControl("CTL.DUR.001", policy.TypeUnsafeDuration),
	}
	row, _ := s.Evaluate(tl, now, IdentityIndex{})
	if row.ConfidenceBasis != evaluation.BasisCoverage {
		t.Fatalf("duration PASS: expected basis %q, got %q", evaluation.BasisCoverage, row.ConfidenceBasis)
	}
}

func TestWrapInPointers_NonEmpty(t *testing.T) {
	findings := []evaluation.Finding{
		{ControlID: "CTL.A.001"},
		{ControlID: "CTL.B.001"},
	}
	result := wrapInPointers(findings)
	if len(result) != 2 {
		t.Fatalf("expected 2 pointers, got %d", len(result))
	}
	if result[0].ControlID != "CTL.A.001" {
		t.Fatalf("expected CTL.A.001, got %v", result[0].ControlID)
	}
}
