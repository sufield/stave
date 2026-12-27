// Package applycmd is the engine behind `stave apply` (and the apply facade
// in pkg/stave). It owns the load -> compute -> render pipeline so the command
// stays a thin shell. cli/ui concerns (progress runtime, hints, exit routing)
// stay command-side.
package applycmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/sufield/stave/internal/adapters/controls/controlset"

	"github.com/sufield/stave/internal/adapters/acknowledgment"
	"github.com/sufield/stave/internal/adapters/observations"
	"github.com/sufield/stave/internal/adapters/telemetry"
	appeval "github.com/sufield/stave/internal/app/eval"
	"github.com/sufield/stave/internal/app/exemptlapse"
	"github.com/sufield/stave/internal/app/reachability"
	"github.com/sufield/stave/internal/app/staleness"
	appcontracts "github.com/sufield/stave/internal/core/contracts"
	policy "github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/internal/core/evaluation"
	"github.com/sufield/stave/internal/core/evaluation/remediation"
	"github.com/sufield/stave/internal/core/evaluation/risk"
	"github.com/sufield/stave/internal/core/kernel"
	"github.com/sufield/stave/internal/core/ports"
	"github.com/sufield/stave/internal/facade/applycore"
	"github.com/sufield/stave/internal/platform/providers/aws/iam"
	"github.com/sufield/stave/internal/sanitize"
	"github.com/sufield/stave/internal/version"
)

// ErrInvalidInput marks input errors in the standard pipeline (e.g. a bad
// --format) so the pkg/stave facade maps them to ErrInvalidInput (exit 2).
var ErrInvalidInput = errors.New("invalid input")

// StandardRequest is the parsed input for the default `apply` (standard
// evaluation) path. All fields are primitives or stdlib types.
type StandardRequest struct {
	Controls           controlset.Spec
	ObservationsDir    string
	MaxUnsafe          string // raw --max-unsafe (e.g. "168h", "7d"); parsed by the engine
	EvalTime           string // raw --eval-time (RFC3339) or ""; parsed by the engine
	SanitizeIDs        bool
	PathMode           string
	Format             string
	Verbose            bool
	AckFile            string
	IntegrityManifest  string
	IntegrityPublicKey string
	TracePath          string
	AssertRecent       string    // --assert-recent: fail fast if newest snapshot older than this
	FreshnessThreshold string    // --freshness-threshold: downgrade confidence when stale ("" means DefaultFreshnessThreshold)
	SkipFreshness      bool      // --skip-freshness: disable confidence downgrade
	Stdin              io.Reader // used only when ObservationsDir == "-" (stdin observations)

	// ControlIDAllowlist scopes evaluation to only these control IDs
	// (`apply --pack`). Empty = whole catalog.
	ControlIDAllowlist []string

	// IncludeAtomic includes per-control (atomic) findings in output.
	// When false (default), only compound chain findings are rendered;
	// atomic findings still evaluate but are suppressed from output.
	IncludeAtomic bool

	FindingsOnly      bool // --findings-only: suppress indeterminate from output
	IndeterminateOnly bool // --indeterminate-only: suppress confirmed findings from output

	VerifyKey     string // --verify-key: path to Ed25519 public key PEM
	RequireSigned bool   // --require-signed: refuse to evaluate unsigned snapshots

	ExcludeLifecycle []string // --exclude-lifecycle: drop controls with these lifecycle statuses

	// AttestationStatus is populated by the facade's pre-evaluation
	// verification pass when --verify-key is set. Nil when no
	// verification was requested.
	AttestationStatus *evaluation.AttestationStatus
}

// StandardResult is the rendered outcome of a standard evaluation. Everything
// the command needs for exit routing + summary rendering crosses as a
// primitive so the command holds no internal evaluation types.
type StandardResult struct {
	Output                     []byte   // the report (stdout)
	Warnings                   []string // stderr-bound (new-only history warnings)
	SecurityState              string   // COMPLIANT | AT_RISK | INCONCLUSIVE | NON_COMPLIANT
	Gate                       string   // ALLOW | ADVISORY | BLOCK
	SummaryMessage             string   // outcome.SummaryMessage()
	LapsedExemptionCount       int
	CompoundFindingCount       int  // number of compound chain findings
	CompoundOnlyMode           bool // true when atomic findings suppressed
	UnchainedHighSeverityCount int  // critical/high findings not in any chain
	IndeterminateCount         int  // controls that could not be evaluated (data gaps)
	UnevaluatedCount           int  // assets no control evaluated (no control reads their fields)
}

// EvaluateStandard runs the default `apply` pipeline: load the acceptance
// file, evaluate via the applycore engine, annotate reachability and
// freshness context, render the report to bytes, and compute the gating
// decision.
func EvaluateStandard(ctx context.Context, req StandardRequest) (StandardResult, error) {
	acceptance, err := loadAcceptance(req.AckFile)
	if err != nil {
		return StandardResult{}, err
	}

	maxUnsafe, now, err := parseStandardTimes(req.MaxUnsafe, req.EvalTime)
	if err != nil {
		return StandardResult{}, err
	}

	// Staleness gate (--assert-recent): run before evaluation so a stale
	// snapshot fails fast. A breach maps to exit 2 via ErrInvalidInput.
	if req.AssertRecent != "" && req.ObservationsDir != "-" {
		if msg, stale, serr := checkStaleness(ctx, req.ObservationsDir, req.AssertRecent, now); serr != nil {
			return StandardResult{}, serr
		} else if stale {
			return StandardResult{}, fmt.Errorf("%s: %w", msg, ErrInvalidInput)
		}
	}

	var tracer ports.Tracer
	var fileTracer *telemetry.LocalFileTracer
	if req.TracePath != "" {
		fileTracer = telemetry.NewLocalFileTracer()
		tracer = fileTracer
	}

	// Stdin observations (`apply -o -`): override the dir loader with a
	// stdin-reading repository so applycore reads the bundle from req.Stdin.
	var obsRepo appcontracts.ObservationRepository
	if req.ObservationsDir == "-" {
		stdinRepo, serr := observations.NewStdinObservationLoader(observations.NewObservationLoader(), req.Stdin)
		if serr != nil {
			return StandardResult{}, fmt.Errorf("init stdin observation loader: %w", serr)
		}
		obsRepo = stdinRepo
	}

	var controlWarnings bytes.Buffer
	result, err := applycore.Run(ctx, applycore.Inputs{
		ControlWarnings:     &controlWarnings,
		SnapshotsDir:        req.ObservationsDir,
		Controls:            req.Controls,
		ChainsDir:           "",
		IntegrityManifest:   req.IntegrityManifest,
		IntegrityPublicKey:  req.IntegrityPublicKey,
		MaxUnsafe:           maxUnsafe,
		EvalTime:            now,
		ExemptionRules:      acceptance.Exemptions,
		ExceptionRules:      acceptance.Exceptions,
		AcknowledgmentRules: acceptance.Acknowledgments,
		Tracer:              tracer,
		ObservationRepo:     obsRepo,
		ControlIDAllowlist:  req.ControlIDAllowlist,
		ExcludeLifecycle:    req.ExcludeLifecycle,
	})
	if err != nil {
		return StandardResult{}, fmt.Errorf("evaluate: %w", err)
	}
	report := result.Report

	if req.AttestationStatus != nil {
		report.Metadata.Attestation = req.AttestationStatus
	}

	if err = annotateReport(ctx, report, req, now); err != nil {
		return StandardResult{}, err
	}

	var out []byte
	var warnings []string
	if w := strings.TrimSpace(controlWarnings.String()); w != "" {
		warnings = strings.Split(w, "\n")
	}
	sanitizer := sanitize.Policy{SanitizeIDs: req.SanitizeIDs, PathMode: sanitize.PathMode(req.PathMode)}.NewSanitizer()
	sanitizer.AddNames(result.Snapshots...)
	out, err = renderReport(ctx, req.Format, req.Verbose, req.IncludeAtomic, req.FindingsOnly, req.IndeterminateOnly, sanitizer, report, result.Controls)
	if err != nil {
		return StandardResult{}, err
	}

	if fileTracer != nil {
		lt := fileTracer.Finalize(ports.FinalizeArgs{StaveVersion: version.String})
		if req.SanitizeIDs {
			lt.Sanitize(sanitizer)
		}
		if writeErr := telemetry.WriteTraceFile(lt, req.TracePath); writeErr != nil {
			slog.Warn("failed to write logic trace", "path", req.TracePath, "error", writeErr)
		}
	}

	lapsed := exemptlapse.Detect(exemptlapse.Input{
		Findings: report.Findings,
		EvalTime: now,
	})

	outcome := evaluation.EnforcementPolicy{}.Evaluate(report.SecurityState)

	compoundOnly := !req.IncludeAtomic && report.HasChainFindings()

	var unchainedCount int
	if compoundOnly {
		atomicIDs := make([]kernel.ControlID, len(report.Findings))
		atomicSevs := make(map[kernel.ControlID]policy.Severity, len(report.Findings))
		for i := range report.Findings {
			atomicIDs[i] = report.Findings[i].ControlID
			atomicSevs[report.Findings[i].ControlID] = report.Findings[i].ControlSeverity
		}
		unchainedCount = len(risk.LintUnchainedHighSeverity(atomicIDs, atomicSevs, report.ChainFindings))
	}

	return StandardResult{
		Output:                     out,
		Warnings:                   warnings,
		SecurityState:              string(report.SecurityState),
		Gate:                       string(outcome.Signal),
		SummaryMessage:             outcome.SummaryMessage(),
		LapsedExemptionCount:       len(lapsed),
		CompoundFindingCount:       len(report.ChainFindings),
		CompoundOnlyMode:           compoundOnly,
		UnchainedHighSeverityCount: unchainedCount,
		IndeterminateCount:         report.IndeterminateCount(),
		UnevaluatedCount:           len(report.UnevaluatedAssets),
	}, nil
}

// parseStandardTimes parses the raw --max-unsafe and --eval-time flag strings into
// the engine's reference duration and time. Bad values wrap ErrInvalidInput
// (exit 2).
//
// When --eval-time is empty it materializes the wall clock as time.Now().UTC(),
// matching the pre-facade command which passed params.clock.Now()
// (ports.RealClock{}.Now() == time.Now().UTC()) as a concrete time. The engine
// then builds a FixedClock (IsUserProvided=true) and uses that wall clock as
// the audit reference. Returning the zero time instead would make the engine
// fall back to the latest snapshot's CapturedAt (RealClock, IsUserProvided=
// false), silently changing durations, security_state, gating, and the exit
// code on every no---eval-time run. --eval-time is normalized to UTC to match the
// pre-facade parseEvalTime, so non-UTC offsets render byte-identically.
func annotateReport(ctx context.Context, report *evaluation.ComplianceReport, req StandardRequest, now time.Time) error {
	if err := annotateReachability(report, req.ObservationsDir); err != nil {
		return err
	}
	return annotateFreshness(ctx, report, req.ObservationsDir, req.FreshnessThreshold, req.SkipFreshness, now)
}

func parseStandardTimes(maxUnsafeStr, nowStr string) (time.Duration, time.Time, error) {
	// Parse unconditionally: the pre-facade appeval.parseMaxUnsafeDuration
	// rejected an empty value (kernel.ParseDuration → ErrEmptyDuration → exit
	// 2). Guarding on != "" would silently treat an explicit --max-unsafe ""
	// as 0 and evaluate (exit 3), a behavior change.
	maxUnsafe, err := kernel.ParseDuration(maxUnsafeStr)
	if err != nil {
		return 0, time.Time{}, fmt.Errorf("parse --max-unsafe %q: %w: %w", maxUnsafeStr, err, ErrInvalidInput)
	}
	if nowStr == "" {
		return maxUnsafe, time.Now().UTC(), nil
	}
	t, err := time.Parse(time.RFC3339, nowStr)
	if err != nil {
		return 0, time.Time{}, fmt.Errorf("parse --eval-time %q: %w: %w", nowStr, err, ErrInvalidInput)
	}
	return maxUnsafe, t.UTC(), nil
}

// checkStaleness loads snapshots and applies the --assert-recent threshold.
// Returns (message, stale, error); a malformed duration is surfaced as a
// stale message so the command maps it to exit 2.
func checkStaleness(ctx context.Context, obsDir, assertRecent string, now time.Time) (string, bool, error) {
	threshold, err := time.ParseDuration(assertRecent)
	if err != nil {
		return fmt.Sprintf("parse --assert-recent %q: %v", assertRecent, err), true, nil
	}
	loaded, err := observations.NewObservationLoader().LoadSnapshots(ctx, obsDir)
	if err != nil {
		return "", false, fmt.Errorf("load snapshots for staleness check: %w", err)
	}
	sr := staleness.Check(loaded.Snapshots, threshold, now)
	if sr.IsStale() {
		return sr.Message, true, nil
	}
	return "", false, nil
}

// RenderJSON returns report as out.v0.1 JSON with every finding included,
// the bytes `stave apply --format json --include-atomic` writes. The JSON
// writer validates them against the output schema and each finding against
// finding.v1; a failure wraps ErrOutputContractFailed.
func RenderJSON(ctx context.Context, report *evaluation.ComplianceReport, controls []policy.ControlDefinition) ([]byte, error) {
	return renderReport(ctx, "json", false, true, false, false, nil, report, controls)
}

// renderReport runs the output pipeline (marshaler + enricher + coverage)
// into a byte buffer. When includeAtomic is false, per-control findings are
// suppressed from the output (compound-only default mode).
func renderReport(ctx context.Context, format string, verbose bool, includeAtomic bool, findingsOnly bool, indeterminateOnly bool, sanitizer kernel.Sanitizer, report *evaluation.ComplianceReport, controls []policy.ControlDefinition) ([]byte, error) {
	marshaler, err := buildFindingWriter(format, verbose, indeterminateOnly)
	if err != nil {
		return nil, err
	}
	enricher := remediation.NewPlanner()

	atomicControlIDs := make([]kernel.ControlID, 0, len(report.Findings))
	atomicSeverities := make(map[kernel.ControlID]policy.Severity, len(report.Findings))
	atomicFailures := make([]risk.FailingControl, 0, len(report.Findings))
	for i := range report.Findings {
		cid := report.Findings[i].ControlID
		atomicControlIDs = append(atomicControlIDs, cid)
		atomicSeverities[cid] = report.Findings[i].ControlSeverity
		atomicFailures = append(atomicFailures, report.Findings[i].ToFailingControl())
	}
	controlLookup := make(map[kernel.ControlID]*policy.ControlDefinition, len(controls))
	for i := range controls {
		controlLookup[controls[i].ID] = &controls[i]
	}

	enrichFn := func(rep *evaluation.ComplianceReport) (appcontracts.EnrichedResult, error) {
		enriched, enrichErr := appeval.Enrich(enricher, sanitizer, rep)
		if enrichErr != nil {
			return enriched, fmt.Errorf("enrich findings: %w", enrichErr)
		}
		if !includeAtomic && rep.HasChainFindings() {
			enriched.Result.CompoundOnlyMode = true
			enriched.Result.UnchainedHighSeverity = risk.LintUnchainedHighSeverity(
				atomicControlIDs, atomicSeverities, rep.ChainFindings)
			enriched.Result.ChainSuggestions = risk.SuggestChains(
				atomicFailures, rep.ChainFindings, controlLookup)
			enriched.Findings = nil
			enriched.MarkerFindings = nil
		}
		if findingsOnly {
			enriched.IndeterminateFindings = nil
			enriched.Result.UncheckedChains = nil
		}
		if indeterminateOnly {
			enriched.Findings = nil
			enriched.MarkerFindings = nil
		}
		return enriched, nil
	}
	pipeline := &appeval.OutputPipeline{
		Marshaler:       marshaler,
		Enricher:        enrichFn,
		CoveragePosture: buildCoveragePosture(controls, nil),
	}
	var buf bytes.Buffer
	if err := pipeline.Run(ctx, &buf, report); err != nil {
		return nil, fmt.Errorf("run output pipeline: %w", err)
	}
	data := buf.Bytes()
	if len(data) == 0 {
		return nil, errors.New("output pipeline produced empty output")
	}
	if format == "json" && !json.Valid(data) {
		return nil, fmt.Errorf("output pipeline produced invalid JSON (%d bytes)", len(data))
	}
	return data, nil
}

// --- enrichment (moved verbatim from cmd/apply/run_owners.go + run_reachability.go) ---

const reachabilityBundleName = "observations.json"

func annotateReachability(report *evaluation.ComplianceReport, obsDir string) error {
	if obsDir == "" || len(report.Findings) == 0 {
		return nil
	}
	if obsDir == "-" {
		slog.Debug("annotate reachability: stdin observation mode; skipping bundle lookup", "obs_dir", obsDir)
		return nil
	}

	bundlePath := filepath.Join(obsDir, reachabilityBundleName)
	snapshots, err := observations.LoadFile(bundlePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			slog.Debug("annotate reachability: no bundle file in observations dir; skipping", "obs_dir", obsDir)
			return nil
		}
		return fmt.Errorf("annotate reachability: malformed bundle at %q: %w", bundlePath, err)
	}
	if len(snapshots) == 0 {
		return nil
	}
	snap := &snapshots[len(snapshots)-1]
	idx := iam.BuildResourceAccessIndex(snap)
	if idx == nil {
		return nil
	}

	remFindings := make([]remediation.Finding, len(report.Findings))
	for i := range report.Findings {
		remFindings[i] = remediation.Finding{Finding: report.Findings[i]}
	}
	reachability.AnnotateFindings(remFindings, idx)
	for i := range remFindings {
		report.Findings[i].Reachability = remFindings[i].Reachability
	}
	return nil
}

// DefaultFreshnessThreshold is the snapshot age past which findings are
// downgraded to LOW confidence when the request leaves FreshnessThreshold
// empty. It matches the `stave apply --freshness-threshold` default.
const DefaultFreshnessThreshold = "24h"

// annotateFreshness runs the FM-034 post-eval freshness pass: if the
// most recent snapshot is older than the threshold, downgrade every
// finding's Confidence to LOW and record the reason. Verdicts, exit
// codes, and SecurityState are unaffected.
func annotateFreshness(ctx context.Context, report *evaluation.ComplianceReport, obsDir string, thresholdStr string, skip bool, now time.Time) error {
	if skip || obsDir == "" || obsDir == "-" {
		return nil
	}
	if thresholdStr == "" {
		thresholdStr = DefaultFreshnessThreshold
	}
	threshold, err := time.ParseDuration(thresholdStr)
	if err != nil {
		return fmt.Errorf("parse --freshness-threshold %q: %w: %w", thresholdStr, err, ErrInvalidInput)
	}

	loaded, err := observations.NewObservationLoader().LoadSnapshots(ctx, obsDir)
	if err != nil {
		slog.Warn("freshness check: could not load snapshots", "error", err)
		return nil
	}
	if len(loaded.Snapshots) == 0 {
		return nil
	}

	sr := staleness.Check(loaded.Snapshots, threshold, now)

	staleCount := applyFreshnessConfidence(report, sr)

	report.InputFreshness = &evaluation.InputFreshness{
		MostRecent:     sr.MostRecent.Format(time.RFC3339),
		AgeHours:       sr.StalenessHrs.Value(),
		ThresholdHours: sr.ThresholdHrs.Value(),
		Stale:          sr.Stale,
		StaleFindings:  staleCount,
	}
	return nil
}

func applyFreshnessConfidence(report *evaluation.ComplianceReport, sr *staleness.Result) int {
	if sr.IsStale() {
		for i := range report.Findings {
			report.Findings[i].Confidence = evaluation.ConfidenceLow
			report.Findings[i].FreshnessReason = sr.Message
		}
		for i := range report.ChainFindings {
			report.ChainFindings[i].Confidence = string(evaluation.ConfidenceLow)
			report.ChainFindings[i].FreshnessReason = sr.Message
		}
		return len(report.Findings)
	}
	for i := range report.Findings {
		if report.Findings[i].Confidence == "" {
			report.Findings[i].Confidence = evaluation.ConfidenceHigh
		}
	}
	for i := range report.ChainFindings {
		if report.ChainFindings[i].Confidence == "" {
			report.ChainFindings[i].Confidence = string(evaluation.ConfidenceHigh)
		}
	}
	return 0
}

// loadAcceptance reads the acceptance file `stave exempt` writes. An
// empty path means none.
func loadAcceptance(path string) (acknowledgment.Acceptance, error) {
	if strings.TrimSpace(path) == "" {
		return acknowledgment.Acceptance{}, nil
	}
	acc, err := acknowledgment.Load(path)
	if err != nil {
		return acknowledgment.Acceptance{}, fmt.Errorf("loading acceptance file %q: %w", path, err)
	}
	return acc, nil
}
