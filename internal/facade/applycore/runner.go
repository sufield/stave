// Package applycore is the evaluation shared by the library (pkg/stave: Apply,
// ExtractFacts and Gate) and the CLI (internal/facade/applycmd). Each builds
// Inputs, calls Run, and converts the *evaluation.ComplianceReport into the
// shape its callers expect.
package applycore

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/sufield/stave/internal/adapters/controls/controlset"

	stavecel "github.com/sufield/stave/internal/adapters/cel"
	"github.com/sufield/stave/internal/adapters/controls/pack"
	ctlyaml "github.com/sufield/stave/internal/adapters/controls/yaml"
	"github.com/sufield/stave/internal/adapters/observations"
	"github.com/sufield/stave/internal/adapters/sirbridge"
	appcapabilities "github.com/sufield/stave/internal/app/capabilities"
	appeval "github.com/sufield/stave/internal/app/eval"
	"github.com/sufield/stave/internal/app/fieldcov"
	"github.com/sufield/stave/internal/app/reachability"
	"github.com/sufield/stave/internal/chaindata"
	"github.com/sufield/stave/internal/core/asset"
	"github.com/sufield/stave/internal/core/capabilities"
	appcontracts "github.com/sufield/stave/internal/core/contracts"
	policy "github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/internal/core/evaluation"
	"github.com/sufield/stave/internal/core/evaluation/engine"
	"github.com/sufield/stave/internal/core/kernel"
	"github.com/sufield/stave/internal/core/ports"
	"github.com/sufield/stave/internal/core/sir"
	"github.com/sufield/stave/internal/core/sirfacts"
	"github.com/sufield/stave/internal/platform/crypto"
	"github.com/sufield/stave/internal/platform/providers/aws"
	"github.com/sufield/stave/internal/platform/providers/aws/iam"
	"github.com/sufield/stave/internal/version"
)

// isLibraryReady wires the AWS provider and the policy library on the first
// call, as cmd/root.NewApp does for the CLI, and returns the error of that setup
// on every call.
var isLibraryReady = setupOnce(func() error {
	aws.Register()
	lib, err := pack.NewLibrary()
	if err != nil {
		return fmt.Errorf("load the embedded library: %w", err)
	}
	appcapabilities.Configure(lib)
	return nil
})

// setupOnce runs setup on the first call and returns its error on every call.
// A panic counts as an error: after it, nobody may go on with half a setup.
func setupOnce(setup func() error) func() error {
	return sync.OnceValue(func() (err error) {
		defer func() {
			if p := recover(); p != nil {
				err = fmt.Errorf("applycore: setup panicked: %v", p)
			}
		}()
		return setup()
	})
}

// DefaultMaxUnsafe is what stave.Apply uses when Config.MaxUnsafe is not set.
// Matches the conventional Stave project default (one week).
const DefaultMaxUnsafe = 168 * time.Hour

// Inputs is the engine-relevant subset of the library config.
// stave.Config and the CLI's request are mapped into this
// shape before calling [Run].
//
// GitMetadata and Tracer are optional CLI affordances —
// applycore stamps them onto the output when supplied so the CLI's
// JSON wire format (run.git_metadata, --trace logic-trace export)
// stays identical between
// the library and direct cmd/apply paths.
type Inputs struct {
	SnapshotsDir string
	Controls     controlset.Spec
	// LoadedControls, when non-nil, is evaluated instead of loading
	// Controls, which then only names the source in the report.
	LoadedControls []policy.ControlDefinition
	// ControlWarnings receives the warnings for defects in user controls
	// that declare a spec version before the rule (one line each). Nil
	// logs them at debug level.
	ControlWarnings io.Writer
	// ChainSources are controlset.Builtin or chain folders, as in
	// controlset.Spec. Empty means the built-in chains only.
	ChainSources        []string
	MaxUnsafe           time.Duration // used as given; 0 tolerates no unsafe time
	EvalTime            time.Time
	ExemptionRules      *policy.ExemptionConfig
	AcknowledgmentRules *policy.AcknowledgmentConfig
	ExceptionRules      *policy.ExceptionConfig
	Tracer              ports.Tracer
	CacheDir            string // where reports are cached; empty means no cache

	// ObservationRepo, when non-nil, overrides the default directory-based
	// observation loader — used by the CLI's stdin path (`apply -o -`) to
	// feed a stdin-reading repository. nil keeps the standard SnapshotsDir
	// loader.
	ObservationRepo appcontracts.ObservationRepository

	// ControlIDAllowlist scopes evaluation to only these control IDs (used by
	// `apply --pack`). Empty means evaluate the whole catalog. Filtering happens
	// after load, so the report, summary, and fingerprint reflect only the
	// scoped set.
	ControlIDAllowlist []string

	// Packs and Services are the names that ControlIDAllowlist comes from, for
	// the scope in the report.
	Packs, Services []string

	// ExcludeLifecycle drops controls whose lifecycle.status matches
	// any of these values before evaluation begins.
	ExcludeLifecycle []string

	// SkipChains evaluates atomic controls only (Config.SkipChains).
	// Chains compose findings across resources.
	SkipChains bool

	// ControlIDPrefix keeps only controls whose ID starts with it (e.g.
	// "CTL.IAM."). Empty keeps all. Applied after ControlIDAllowlist.
	ControlIDPrefix string
}

// Result is the engine's output: the full ComplianceReport plus the
// active controls (which may differ from what the caller passed if
// the workflow loaded controls from disk). When SIR projection
// succeeded post-evaluation, each Report.Findings[i] is annotated
// with ContributingFactIDs by applycore before returning — callers
// don't need to run the projection themselves. SIR build failures
// are best-effort: findings ship un-annotated rather than blocking
// the report.
//
// SIRDocument is the raw projection the same applycore pass already
// built for fact-id correlation. Surfacing it on Result lets
// downstream consumers — pkg/stave.ExportGraph in particular — read
// transitive role chains and per-asset lifecycle without rebuilding
// the document. nil when SIR construction failed: SIRError then
// says why, and the report is still returned. SIRError is also set when an IAM
// policy can't be read: the document then lacks what depends on it.
type Result struct {
	Report             *evaluation.ComplianceReport
	Controls           []policy.ControlDefinition
	SIRDocument        *sir.Document
	SIRError           error
	SilentRiskControls []SilentRiskControl
	Snapshots          []asset.Snapshot
}

// SilentRiskControl identifies a control that may have produced a
// false PASS because required observation fields were absent.
type SilentRiskControl struct {
	ControlID     string   `json:"control_id"`
	Severity      string   `json:"severity"`
	MissingFields []string `json:"missing_fields"`
}

// Run executes the evaluation pipeline: resolve controls, build the
// AuditWorkflow, run PerformAssessment, then annotate reachability
// using the workflow's retained snapshots.
//
// Errors from individual steps are wrapped with the step name so
// callers can distinguish setup failures (CEL init, control load)
// from evaluation failures.
func Run(ctx context.Context, in Inputs) (*Result, error) {
	if in.SnapshotsDir == "" {
		return nil, errors.New("applycore.Run: SnapshotsDir is required")
	}
	if err := isLibraryReady(); err != nil {
		return nil, err
	}

	controls := in.LoadedControls
	if controls == nil {
		var err error
		if controls, err = in.Controls.Load(ctx, in.ControlWarnings); err != nil {
			return nil, fmt.Errorf("load controls: %w", err)
		}
	}

	// Before the filters: ControlIDPrefix edits the slice in place.
	knownIDs := in.Controls.ExcludedIDs()
	for i := range controls {
		knownIDs = append(knownIDs, controls[i].ID)
	}
	if err := checkPrefix(in.ControlIDPrefix, knownIDs); err != nil {
		return nil, err
	}
	controls, exceptionCfg := applyControlFilters(controls, in)
	scope := scopeOf(in, knownIDs, controls)

	clock := buildClock(in.EvalTime)

	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("after loading the controls: %w", err)
	}
	celEval, err := stavecel.NewPredicateEval()
	if err != nil {
		return nil, fmt.Errorf("initialize CEL evaluator: %w", err)
	}

	obsRepo := in.ObservationRepo
	if obsRepo == nil {
		obsRepo = observations.NewObservationLoader()
	}
	wf := &appeval.AuditWorkflow{
		ObservationRepo:  obsRepo,
		SnapshotEnricher: iam.NewChainPropertyEnricher(),
	}

	var chainDefs, ownChains []policy.ChainDefinition
	var unloadedIDs []kernel.ControlID
	if !in.SkipChains {
		chainDefs, ownChains, err = loadChainDefs(in.ChainSources)
		if err != nil {
			return nil, fmt.Errorf("load chains: %w", err)
		}
		unloadedIDs, err = in.Controls.UnloadedBuiltinIDs()
		if err != nil {
			return nil, err //nolint:wrapcheck // already says what failed
		}
	}

	// Build via appeval.NewConfig so Metadata.ResolvedPaths / ControlSource defaults match the cmd/apply
	// path that goes through BuildDependencies. Direct struct
	// initialization would skip the NewConfig setup and cause the
	// output JSON to lose the extensions block
	// (control_source, resolved_paths) that consumers parse.
	plan := appeval.EvaluationPlan{
		ControlsPath:     in.Controls.Path(),
		ObservationsPath: in.SnapshotsDir,
	}
	opts := []appeval.Option{
		appeval.WithMaxUnsafeDuration(in.MaxUnsafe),
		appeval.WithHasher(crypto.NewHasher()),
		appeval.WithExemptionConfig(in.ExemptionRules),
		appeval.WithExceptionConfig(exceptionCfg),
		appeval.WithAcknowledgmentConfig(in.AcknowledgmentRules),
		appeval.WithPreloadedControls(controls),
		appeval.WithPredicateParser(ctlyaml.ParsePredicate),
		appeval.WithCELEvaluator(celEval),
		appeval.WithTracer(in.Tracer),
		appeval.WithChainDefs(chainDefs),
	}
	assessmentCfg := appeval.NewConfig(plan, opts...)
	assessmentCfg.Clock = clock
	assessmentCfg.BuildVersion = version.String
	assessmentCfg.CacheDir = in.CacheDir
	assessmentCfg.ActivePolicies = controls
	assessmentCfg.OwnChainDefs = ownChains
	assessmentCfg.KnownControlIDs = knownIDs
	assessmentCfg.UnloadedControlIDs = unloadedIDs

	report, _, err := wf.PerformAssessment(ctx, assessmentCfg)
	if err != nil {
		return nil, fmt.Errorf("perform assessment: %w", err)
	}
	report.Scope = scope
	if loaded := wf.Controls(); len(loaded) > 0 {
		controls = loaded
	}

	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("after the assessment: %w", err)
	}
	annotateReachability(report.Findings, wf.Snapshots())

	sirDoc, sirErr := annotateContributingFactIDs(report.Findings, controls, wf.Snapshots(), clock.Now(), celEval)
	var unreadErr error
	report.UnreadPolicies, unreadErr = sirbridge.UnreadPolicies(wf.Snapshots())
	sirErr = cmp.Or(sirErr, unreadErr)

	silentRisks := detectSilentRisks(controls, wf.Snapshots())

	return &Result{
		Report:             &report,
		Controls:           controls,
		SIRDocument:        sirDoc,
		SIRError:           sirErr,
		SilentRiskControls: silentRisks,
		Snapshots:          wf.Snapshots(),
	}, nil
}

// annotateContributingFactIDs builds the SIR document for the same
// (controls, snapshots, now) the evaluation just consumed and
// stamps each finding's ContributingFactIDs from the resulting
// fact_ids whose Subject equals the finding's AssetID. The
// annotation closes the trace from a CEL finding to the
// `stave-reason export sir` outputs that describe the same asset.
//
// Best-effort: on a SIR builder failure, which it returns, findings ship
// un-annotated rather than blocking the report. The omitempty
// json tag on ContributingFactIDs preserves the prior wire shape
// for consumers that don't read the new field.
//
// Determinism: [sirfacts.ExtractFacts] sorts its inner walks;
// per-subject grouping here preserves projection emission order.
// Subjects with zero facts (control IDs that never produced a
// fact, or principals not represented as assets) leave the
// finding's slice nil — callers must treat absence as "no facts"
// rather than an error.
func annotateContributingFactIDs(
	findings []evaluation.Finding,
	controls []policy.ControlDefinition,
	snapshots []asset.Snapshot,
	now time.Time,
	celEval policy.PredicateEval,
) (*sir.Document, error) {
	// The SIR is built unconditionally — even with zero findings
	// pkg/stave.ExtractFacts needs the document. Skipping when
	// findings is empty would silently break `stave-reason export sir`
	// on a fixture that has nothing to flag (a remediated-config
	// snapshot, for example).
	//
	// The CoverageSource uses the DefaultContinuityLimit thresholds.
	// Coverage source has no effect on fact extraction —
	// facts don't include the coverage report — but having both
	// callers see identical SIR documents matters for the
	// "library and CLI route through one builder" invariant.
	//
	// A coverage-source construction failure is non-fatal:
	// fact-id annotation is best-effort already (a SIR build
	// failure leaves findings un-annotated rather than blocking
	// the report). Falling back to a nil source preserves the
	// prior behaviour rather than degrading findings.
	opts := []sir.Option{
		sir.WithRoleChainSource(sirbridge.NewAWSRoleChainSource()),
		sir.WithLifecycleSource(sirbridge.NewEngineLifecycleSource(celEval, ctlyaml.ParsePredicate)),
		sir.WithResourceFactGrouper(sirbridge.NewAWSS3FactGrouper()),
	}
	if coverageSrc, covErr := sirbridge.NewEngineCoverageSource(engine.DefaultContinuityLimit, engine.DefaultContinuityLimit); covErr == nil {
		opts = append(opts, sir.WithCoverageSource(coverageSrc))
	}
	builder := sir.NewBuilder(opts...)
	doc, err := builder.Build(controls, snapshots, now)
	if err != nil {
		return nil, fmt.Errorf("build facts: %w", err)
	}
	facts := sirfacts.ExtractFacts(doc)
	bySubject := make(map[string][]string, len(facts))
	for _, f := range facts {
		if f.Subject == "" || f.FactID == "" {
			continue
		}
		bySubject[f.Subject] = append(bySubject[f.Subject], f.FactID)
	}
	for i := range findings {
		if ids, ok := bySubject[string(findings[i].AssetID)]; ok && len(ids) > 0 {
			findings[i].ContributingFactIDs = ids
		}
	}
	return doc, nil
}

// filterControlsByID keeps only controls whose ID is in the allowlist,
// preserving order. Used by `apply --pack` for scoped evaluation.
func filterControlsByID(controls []policy.ControlDefinition, ids []string) []policy.ControlDefinition {
	allow := make(map[string]bool, len(ids))
	for _, id := range ids {
		allow[id] = true
	}
	out := make([]policy.ControlDefinition, 0, len(allow))
	for i := range controls {
		if allow[string(controls[i].ID)] {
			out = append(out, controls[i])
		}
	}
	return out
}

func filterByLifecycle(controls []policy.ControlDefinition, exclude []string) []policy.ControlDefinition {
	drop := make(map[string]bool, len(exclude))
	for _, s := range exclude {
		drop[s] = true
	}
	out := make([]policy.ControlDefinition, 0, len(controls))
	for i := range controls {
		if !drop[string(controls[i].Lifecycle.EffectiveStatus())] {
			out = append(out, controls[i])
		}
	}
	return out
}

// LoadControls loads the controls of spec for read-only inspection
// (e.g. fingerprint explain).
func LoadControls(ctx context.Context, spec controlset.Spec) ([]policy.ControlDefinition, error) {
	if err := isLibraryReady(); err != nil {
		return nil, err
	}
	return spec.Load(ctx, nil) //nolint:wrapcheck // controlset errors carry the fix
}

// applyControlFilters narrows the loaded controls to --pack/--services
// IDs, an ID prefix and the lifecycle exclusions.
func applyControlFilters(controls []policy.ControlDefinition, in Inputs) ([]policy.ControlDefinition, *policy.ExceptionConfig) {
	if len(in.ControlIDAllowlist) > 0 {
		controls = filterControlsByID(controls, in.ControlIDAllowlist)
	}
	if in.ControlIDPrefix != "" {
		controls = slices.DeleteFunc(controls, func(c policy.ControlDefinition) bool {
			return !strings.HasPrefix(string(c.ID), in.ControlIDPrefix)
		})
	}
	if len(in.ExcludeLifecycle) > 0 {
		controls = filterByLifecycle(controls, in.ExcludeLifecycle)
	}
	return controls, in.ExceptionRules
}

// checkPrefix refuses a prefix that no control has: the run would evaluate
// nothing and look clean.
func checkPrefix(prefix string, known []kernel.ControlID) error {
	if prefix == "" || slices.ContainsFunc(known, func(id kernel.ControlID) bool { return strings.HasPrefix(string(id), prefix) }) {
		return nil
	}
	return &appcontracts.FixableError{
		Err:    fmt.Errorf("%w: no control ID starts with %q", appcontracts.ErrNoControls, prefix),
		Fix:    "Correct ControlIDPrefix, or leave it empty to run every control.",
		Reason: "With no control to run, the result would say nothing about your assets.",
	}
}

// scopeOf says which of the known controls don't run, or nil when all do.
func scopeOf(in Inputs, known []kernel.ControlID, controls []policy.ControlDefinition) *evaluation.Scope {
	runs := make(map[kernel.ControlID]bool, len(controls))
	for i := range controls {
		runs[controls[i].ID] = true
	}
	notRun := slices.DeleteFunc(slices.Clone(known), func(id kernel.ControlID) bool { return runs[id] })
	if len(notRun) == 0 {
		return nil
	}
	slices.Sort(notRun)
	return &evaluation.Scope{
		Packs: in.Packs, Services: in.Services, ExcludedControls: in.Controls.ExcludedIDs(),
		ExcludedLifecycles: in.ExcludeLifecycle, ControlIDPrefix: in.ControlIDPrefix,
		ControlsNotRun: len(notRun), NotRun: notRun,
	}
}

// loadChainDefs reads the chains of every source, sorted by ID; no source
// means the embedded catalog. own are those that aren't from the catalog. A
// chain ID found in two sources is an error.
func loadChainDefs(sources []string) (all, own []policy.ChainDefinition, err error) {
	if len(sources) == 0 {
		sources = []string{controlset.Builtin}
	}
	from := map[kernel.ChainID]string{}
	for _, src := range sources {
		var chains []policy.ChainDefinition
		if src == controlset.Builtin {
			chains, err = loadEmbeddedChains()
		} else {
			chains, err = LoadChainFolder(src)
			own = append(own, chains...)
		}
		if err != nil {
			return nil, nil, err
		}
		for i := range chains {
			id := chains[i].ID
			if first, dup := from[id]; dup {
				return nil, nil, &appcontracts.FixableError{
					Err:    fmt.Errorf("chain %s is in both %s and %s", id, first, src),
					Fix:    "Give your chain its own ID, or leave out one of the sources.",
					Reason: "With two chains of one ID, a compound finding could not say which one fired.",
				}
			}
			from[id] = src
		}
		all = append(all, chains...)
	}
	slices.SortFunc(all, func(a, b policy.ChainDefinition) int { return cmp.Compare(a.ID, b.ID) })
	return all, own, nil
}

// LoadChainFolder reads the chains in dir. None is an error.
func LoadChainFolder(dir string) ([]policy.ChainDefinition, error) {
	chains, err := ctlyaml.LoadChains(dir, capabilities.Builtin())
	if err != nil {
		return nil, appcontracts.NewFileError("load chains from", dir, err)
	}
	if len(chains) > 0 {
		return chains, nil
	}
	problem := "has no chains"
	if _, err := os.Stat(dir); errors.Is(err, fs.ErrNotExist) {
		problem = "does not exist"
	}
	return nil, &appcontracts.FixableError{
		Err:    fmt.Errorf("chain folder %s %s; expected .yaml files that each define a chain (id, controls, escalation_threshold)", dir, problem),
		Fix:    "Correct the path, put your chains in the folder, or leave the folder out.",
		Reason: "Without this folder's chains, a result without compound findings would say nothing about them.",
	}
}

func loadEmbeddedChains() ([]policy.ChainDefinition, error) {
	chains, err := ctlyaml.LoadChainsFS(chaindata.FS, "embedded", capabilities.Builtin())
	if err != nil {
		return nil, fmt.Errorf("load embedded chains: %w", err)
	}
	return chains, nil
}

// buildClock returns a FixedClock when now is non-zero, otherwise a
// RealClock. Mirrors the cmd/apply behavior so library and CLI runs
// observe time the same way given the same Now value.
func buildClock(now time.Time) ports.Clock {
	if !now.IsZero() {
		return ports.FixedClock(now)
	}
	return ports.RealClock{}
}

// annotateReachability adds IAM-reachability context to findings
// using the in-memory snapshots. Silently no-ops when the snapshots
// have no IAM data — adopters without identity collection should
// see findings unchanged.
//
// Builds a merged index across every snapshot in the history rather
// than only snapshots[0]: a policy that landed in a later capture
// must still influence the reachability annotation for any finding
// that names the same asset.
func annotateReachability(findings []evaluation.Finding, snapshots []asset.Snapshot) {
	if len(findings) == 0 || len(snapshots) == 0 {
		return
	}
	idx := iam.BuildResourceAccessIndexFromSnapshots(snapshots)
	if idx == nil {
		return
	}
	for i := range findings {
		entries := idx.EntriesFor(findings[i].AssetID)
		if len(entries) == 0 {
			continue
		}
		findings[i].Reachability = reachability.BuildContext(entries)
	}
}

func detectSilentRisks(controls []policy.ControlDefinition, snapshots []asset.Snapshot) []SilentRiskControl {
	results := fieldcov.Analyze(fieldcov.AnalyzeInput{
		Controls:  controls,
		Snapshots: snapshots,
	})
	var out []SilentRiskControl
	for i := range results {
		sr := &results[i]
		if sr.Classification != fieldcov.SilentRisk {
			continue
		}
		out = append(out, SilentRiskControl{
			ControlID:     string(sr.ControlID),
			Severity:      sr.Severity.String(),
			MissingFields: sr.MissingFields.Strings(),
		})
	}
	return out
}
