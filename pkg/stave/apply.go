package stave

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/sufield/stave/internal/adapters/controls/controlset"

	covadapter "github.com/sufield/stave/internal/adapters/coverage"
	"github.com/sufield/stave/internal/adapters/observations"
	policy "github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/internal/core/evaluation"
	"github.com/sufield/stave/internal/core/evaluation/coverage"
	"github.com/sufield/stave/internal/core/findings"
	"github.com/sufield/stave/internal/core/kernel"
	"github.com/sufield/stave/internal/facade/applycmd"
	"github.com/sufield/stave/internal/facade/applycore"
)

// Apply runs Stave's control evaluation against the snapshots in
// cfg.SnapshotsDir and returns the typed assessment. Equivalent to
// `./stave apply` on the command line, minus CLI concerns
// (formatting, output paths).
//
// CLI callers that need the full *evaluation.ComplianceReport (for
// rendering SARIF / JSON / text output) should use
// pkg/stave/cliapi.Apply instead — that path returns both the
// trimmed public Assessment and the raw internal report.
// Callers: outside this repository, in bucket-intent, stave-explorer, stave-hackerone-tests, stave-preflight, semantic-diff.
func Apply(ctx context.Context, cfg Config) (*Assessment, error) {
	r, err := run(ctx, cfg)
	if err != nil {
		return nil, err
	}
	a := buildAssessment(r.Report, r.Controls)
	a.SilentRiskControls = convertSilentRisks(r.SilentRiskControls)
	return a, nil
}

// ApplyJSON runs the same evaluation as Apply and returns the assessment
// as out.v0.1 JSON: the bytes `stave apply --format json --include-atomic`
// writes. The bytes are validated against the output schema, and every
// finding against finding.v1, before they are returned. A failure there is
// Stave's fault, not the input's, and wraps ErrOutputContract; input that
// breaks obs.v0.1 fails earlier with ErrSchemaValidation.
func ApplyJSON(ctx context.Context, cfg Config) ([]byte, error) {
	r, err := run(ctx, cfg)
	if err != nil {
		return nil, err
	}
	out, err := applycmd.RenderJSON(ctx, r.Report, r.Controls)
	if err != nil {
		return nil, fmt.Errorf("render out.v0.1: %w", err)
	}
	return out, nil
}

func run(ctx context.Context, cfg Config) (*applycore.Result, error) {
	if (cfg.SnapshotsDir == "") == (cfg.Snapshot == nil) {
		return nil, errors.New("stave.Apply: set exactly one of Config.SnapshotsDir and Config.Snapshot")
	}

	controls, err := controlSpec(cfg.ControlsDir, cfg.ControlSources)
	if err != nil {
		return nil, fmt.Errorf("select controls: %w", err)
	}
	chains, err := chainSources(cfg)
	if err != nil {
		return nil, fmt.Errorf("select chains: %w", err)
	}
	in := applyInputs(cfg, controls, chains)
	if cfg.Snapshot != nil {
		repo, repoErr := observations.NewStdinObservationLoader(nil, cfg.Snapshot)
		if repoErr != nil {
			return nil, fmt.Errorf("read snapshot: %w", repoErr)
		}
		in.SnapshotsDir = "-"
		in.ObservationRepo = repo
	}
	r, err := applycore.Run(ctx, in)
	if err != nil {
		return nil, fmt.Errorf("run: %w", err)
	}
	return r, nil
}

// applyInputs maps the public Config to the applycore.Inputs shape.
//
// The rule configs and Tracer are aliased types — they pass through
// unchanged. Library callers may leave them nil.
func applyInputs(cfg Config, controls controlset.Spec, chains []string) applycore.Inputs {
	// The engine falls back to the latest snapshot's time when no time is
	// set. The library promises the current time, as the CLI does.
	evalTime := cfg.EvalTime
	if evalTime.IsZero() {
		evalTime = time.Now().UTC()
	}
	return applycore.Inputs{
		SnapshotsDir:        cfg.SnapshotsDir,
		Controls:            controls,
		ChainSources:        chains,
		IntegrityManifest:   cfg.IntegrityManifest,
		IntegrityPublicKey:  cfg.IntegrityPublicKey,
		MaxUnsafe:           cmp.Or(cfg.MaxUnsafe, applycore.DefaultMaxUnsafe),
		EvalTime:            evalTime,
		ExemptionRules:      cfg.ExemptionRules,
		AcknowledgmentRules: cfg.AcknowledgmentRules,
		ExceptionRules:      cfg.ExceptionRules,
		Tracer:              cfg.Tracer,
		CacheDir:            cfg.CacheDir,
		SkipChains:          cfg.SkipChains,
		ControlIDPrefix:     cfg.ControlIDPrefix,
	}
}

// buildAssessment converts a *evaluation.ComplianceReport plus its
// active controls into the public *Assessment shape. Exported
// because pkg/stave/cliapi.Apply uses it after running its own
// orchestration; library consumers building Assessments from
// arbitrary reports may also call it directly.
//
// Each Finding's [Finding.ContributingFactIDs] is copied from the
// internal evaluation.Finding when present. applycore.Run stamps
// those ids post-evaluation by building the SIR projection for
// the same controls/snapshots/now the evaluator consumed; callers
// that construct a ComplianceReport themselves may leave the
// internal field empty (the public Finding's slice will be nil)
// without breaking the call.
func buildAssessment(report *evaluation.ComplianceReport, controls []policy.ControlDefinition) *Assessment {
	if report == nil {
		return nil
	}
	return &Assessment{
		SchemaVersion: string(kernel.SchemaOutput),
		Status:        Status(report.SecurityState),
		Run: RunInfo{
			StaveVersion: report.Run.StaveVersion,
			EvalTime:     report.Run.EvalTime,
			MaxUnsafe:    time.Duration(report.Run.MaxUnsafeDuration),
		},
		UnevaluatedAssets: convertUnevaluatedAssets(report.UnevaluatedAssets),
		Findings:          convertFindings(report.Findings),
		MarkerFindings:    convertFindings(report.MarkerFindings),
		Issues:            report.Issues,
		Coverage:          buildCoverage(controls),
		ChainFindings:     convertChainFindings(report.ChainFindings),
		UncheckedChains:   convertUncheckedChains(report.UncheckedChains),
		Indeterminate:     convertFindings(report.IndeterminateFindings),
	}
}

// convertChainFindings copies compound-finding records from the
// internal report into the library's typed ChainFinding slice,
// applying ChainID typing at the boundary.
func convertChainFindings(cfs []findings.CompoundFinding) []ChainFinding {
	if len(cfs) == 0 {
		return nil
	}
	out := make([]ChainFinding, len(cfs))
	for i := range cfs {
		out[i] = convertCompoundFinding(&cfs[i])
	}
	return out
}

func convertFindings(fs []evaluation.Finding) []Finding {
	out := make([]Finding, len(fs))
	for i := range fs {
		out[i] = convertFinding(&fs[i])
	}
	return out
}

func convertFinding(f *evaluation.Finding) Finding {
	out := Finding{
		FindingID:                  f.FindingID,
		ControlID:                  f.ControlID,
		ControlName:                f.ControlName,
		ControlDescription:         f.ControlDescription,
		Exploitability:             string(f.Exploitability),
		DecidingLayer:              string(f.DecidingLayer),
		ControlCCMV4:               f.ControlCCMV4,
		AssetID:                    f.AssetID,
		AssetType:                  f.AssetType,
		AssetLastSeenAt:            f.AssetLastSeenAt,
		Severity:                   Severity(f.SeverityLabel()),
		Classification:             f.Classification,
		ScopeTags:                  f.ScopeTags,
		ControlCompliance:          convertCompliance(f.ControlCompliance),
		Remediation:                convertRemediation(f),
		ReasoningTrace:             f.ReasoningTrace,
		ChainMembership:            convertChainMembership(f.ChainMembership),
		Defect:                     f.Defect,
		Infection:                  f.Infection,
		Failure:                    f.Failure,
		ControlScope:               f.Scope,
		CorpusReference:            f.CorpusReference,
		Suppression:                f.Suppression,
		Delta:                      convertDelta(f.Delta),
		LifecycleEscalatedSeverity: Severity(f.LifecycleEscalatedSeverityValue().String()),
		FirstUnsafeAt:              f.Evidence.FirstUnsafeAt,
		LastSeenUnsafeAt:           f.Evidence.LastSeenUnsafeAt,
		UnsafeDurationHours:        f.Evidence.UnsafeDurationHours,
		ContributingFactIDs:        f.ContributingFactIDs,
	}
	if dl, ok := f.LifecycleDeadline(); ok {
		out.LifecycleDeadline = dl
	}
	if days, ok := f.LifecycleDaysRemaining(); ok {
		out.LifecycleDaysRemaining = &days
	}
	if f.HasReachability() {
		out.Reachability = &Reachability{
			TotalReachablePrincipals:   f.Reachability.TotalReachablePrincipals,
			PrivilegedPrincipalCount:   f.Reachability.PrivilegedPrincipalCount,
			HighestPrivilegePrincipal:  f.Reachability.HighestPrivilegePrincipal.String(),
			ExternalPrincipalReachable: f.Reachability.ExternalPrincipalReachable,
		}
	}
	return out
}

func convertDelta(ds []policy.DeltaPath) []DeltaPath {
	if len(ds) == 0 {
		return nil
	}
	out := make([]DeltaPath, len(ds))
	for i, d := range ds {
		out[i] = DeltaPath{
			PropertyLabel: d.PropertyLabel,
			PropertyPath:  d.PropertyPath,
			CurrentValue:  d.CurrentValue,
			FixAction:     d.FixAction,
		}
	}
	return out
}

func convertCompliance(m policy.ComplianceMapping) map[string]string {
	if len(m) == 0 {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[string(k)] = string(v)
	}
	return out
}

// convertRemediation resolves the finding's remediation guidance
// the same way the enrichment pipeline does: catalog-authored spec
// first, class-based default as fallback. Consumers get a
// non-empty Remediation whenever the engine can produce one.
func convertRemediation(f *evaluation.Finding) Remediation {
	return remediationFromSpec(remediationSpecFor(f))
}

func remediationFromSpec(spec policy.RemediationSpec) Remediation {
	r := Remediation{
		Description: spec.Description,
		Action:      spec.Action,
		Example:     spec.Example,
		Confidence:  spec.Confidence,
	}
	for _, c := range spec.Changes {
		r.Changes = append(r.Changes, PropertyChange{
			PropertyPath:   c.PropertyPath,
			CurrentValue:   c.CurrentValue,
			RequiredValue:  c.RequiredValue,
			HasSafeDefault: c.HasSafeDefault,
		})
	}
	return r
}

func remediationSpecFor(f *evaluation.Finding) policy.RemediationSpec {
	if f.HasControlRemediation() {
		return *f.ControlRemediation
	}
	return policy.DefaultRemediationForClass(f.ControlID.Classify())
}

// buildCoverage builds the per-tool, per-domain coverage posture
// using the same path the CLI uses: load the embedded alternative-
// tool inventories and aggregate them against the active controls.
// Inventory load errors are treated as absence — coverage posture
// is decorative, not foundational.
func buildCoverage(controls []policy.ControlDefinition) CoveragePosture {
	if len(controls) == 0 {
		return CoveragePosture{}
	}
	inventories, err := covadapter.LoadEmbedded()
	if err != nil {
		return CoveragePosture{}
	}
	return coverage.BuildCoverageIndex(controls, inventories)
}
