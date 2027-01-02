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
// cfg.SnapshotsDir, or against the one snapshot in cfg.Snapshot, and returns
// the typed assessment. Equivalent to `./stave apply` on the command line,
// minus CLI concerns (formatting, output paths).
//
// No findings doesn't mean safe. Call a result clean only when these are all empty:
// Findings, ChainFindings, WithinLimit, Indeterminate, UndecidedMarkers,
// UncheckedChains, UnevaluatedAssets, UnlistedKinds, UnreadPolicies and
// SilentRiskControls. Then look at Scope and ExemptedAssets: they name what you
// left out yourself. Findings also lists the ones that somebody accepted; see
// [Finding.IsSuppressed].
//
// A wrong cfg gives an error that wraps [ErrInvalidInput]. Calls may run in
// parallel, each with its own cfg.Snapshot; they may share a CacheDir.
func Apply(ctx context.Context, cfg Config) (*Assessment, error) {
	r, err := run(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("stave.Apply: %w", err)
	}
	a, err := buildAssessment(r.Report, r.Controls, r.SilentRiskControls)
	if err != nil {
		return nil, fmt.Errorf("stave.Apply: %w", err)
	}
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
		return nil, fmt.Errorf("stave.ApplyJSON: %w", err)
	}
	out, err := applycmd.RenderJSON(ctx, r.Report, r.Controls)
	if err != nil {
		return nil, fmt.Errorf("stave.ApplyJSON: render out.v0.1: %w", err)
	}
	return out, nil
}

// run is the evaluation behind Apply, ApplyJSON and ExtractFacts. They add their
// own name to its errors.
func run(ctx context.Context, cfg Config) (*applycore.Result, error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err //nolint:wrapcheck // the caller adds the function's name
	}
	controls, err := controlSpec(cfg.ControlsDir, cfg.ControlSources)
	if err != nil {
		return nil, fmt.Errorf("select controls: %w", err)
	}
	chains, err := chainSources(cfg)
	if err != nil {
		return nil, fmt.Errorf("select chains: %w", err)
	}
	in, err := applyInputs(cfg, controls, chains)
	if err != nil {
		return nil, err
	}
	r, err := applycore.Run(ctx, in)
	if err != nil {
		return nil, fmt.Errorf("run: %w", err)
	}
	if r == nil || r.Report == nil {
		return nil, errors.New("the evaluation gave no report; this is a bug in Stave")
	}
	return r, nil
}

// applyInputs maps the public Config to the applycore.Inputs shape.
//
// The rule configs and Tracer are aliased types — they pass through
// unchanged. Library callers may leave them nil.
func applyInputs(cfg Config, controls controlset.Spec, chains []string) (applycore.Inputs, error) {
	// The engine falls back to the latest snapshot's time when no time is
	// set. The library promises the current time, as the CLI does.
	evalTime := cfg.EvalTime
	if evalTime.IsZero() {
		evalTime = time.Now()
	}
	in := applycore.Inputs{
		SnapshotsDir:        cfg.SnapshotsDir,
		Controls:            controls,
		ChainSources:        chains,
		MaxUnsafe:           cmp.Or(cfg.MaxUnsafe, applycore.DefaultMaxUnsafe),
		EvalTime:            evalTime.UTC(),
		ExemptionRules:      cfg.ExemptionRules,
		AcknowledgmentRules: cfg.AcknowledgmentRules,
		ExceptionRules:      cfg.ExceptionRules,
		Tracer:              cfg.Tracer,
		CacheDir:            cfg.CacheDir,
		SkipChains:          cfg.SkipChains,
		ControlIDPrefix:     cfg.ControlIDPrefix,
	}
	if cfg.Snapshot != nil {
		repo, err := observations.NewStdinObservationLoader(nil, cfg.Snapshot)
		if err != nil {
			return in, fmt.Errorf("read snapshot: %w", err)
		}
		in.SnapshotsDir = "-"
		in.ObservationRepo = repo
	}
	return in, nil
}

// buildAssessment converts the result of a run into the public *Assessment
// shape.
//
// Each Finding's [Finding.ContributingFactIDs] is copied from the
// internal evaluation.Finding when present. applycore.Run stamps
// those ids post-evaluation by building the SIR projection for
// the same controls/snapshots/now the evaluator consumed; callers
// that construct a ComplianceReport themselves may leave the
// internal field empty (the public Finding's slice will be nil)
// without breaking the call.
func buildAssessment(report *evaluation.ComplianceReport, controls []policy.ControlDefinition, silent []applycore.SilentRiskControl) (*Assessment, error) {
	coverage, err := buildCoverage(controls)
	if err != nil {
		return nil, err
	}
	return &Assessment{
		SchemaVersion: string(kernel.SchemaOutput),
		Status:        Status(report.SecurityState),
		Run: RunInfo{
			StaveVersion: report.Run.StaveVersion,
			EvalTime:     report.Run.EvalTime,
			MaxUnsafe:    time.Duration(report.Run.MaxUnsafeDuration),
		},
		UnevaluatedAssets:  convertUnevaluatedAssets(report.UnevaluatedAssets),
		Findings:           convertFindings(report.Findings),
		MarkerFindings:     convertFindings(report.MarkerFindings),
		Issues:             append([]Issue{}, report.Issues...), // empty, never nil
		Coverage:           coverage,
		SilentRiskControls: convertSilentRisks(silent),
		ChainFindings:      convertChainFindings(report.ChainFindings),
		UncheckedChains:    convertUncheckedChains(report.UncheckedChains),
		Indeterminate:      convertFindings(report.IndeterminateFindings),
		WithinLimit:        append([]ThresholdItem{}, report.WithinLimit...), // empty, never nil
		UndecidedMarkers:   convertFindings(report.UndecidedMarkers),
		UnlistedKinds:      append([]UnlistedKind{}, report.UnlistedKinds...), // empty, never nil
		Scope:              report.Scope,
		ExemptedAssets:     append([]ExemptedAsset{}, report.ExemptedAssets...), // empty, never nil
		UnreadPolicies:     append([]UnreadPolicy{}, report.UnreadPolicies...),  // empty, never nil
	}, nil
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
// The inventories are part of the program, so an error is a bug in Stave.
func buildCoverage(controls []policy.ControlDefinition) (CoveragePosture, error) {
	if len(controls) == 0 {
		return CoveragePosture{}, nil
	}
	inventories, err := covadapter.LoadEmbedded()
	if err != nil {
		return CoveragePosture{}, fmt.Errorf("load the built-in tool inventories: %w", err)
	}
	return coverage.BuildCoverageIndex(controls, inventories), nil
}
