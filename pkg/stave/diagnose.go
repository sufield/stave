package stave

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"time"

	"github.com/sufield/stave/internal/adapters/cel"
	ctlbuiltin "github.com/sufield/stave/internal/adapters/controls/builtin"
	ctlyaml "github.com/sufield/stave/internal/adapters/controls/yaml"
	evaljson "github.com/sufield/stave/internal/adapters/evaluation"
	outjson "github.com/sufield/stave/internal/adapters/output/json"
	outtext "github.com/sufield/stave/internal/adapters/output/text"
	appdiagnose "github.com/sufield/stave/internal/app/diagnose"
	policytrace "github.com/sufield/stave/internal/app/diagnose/trace"
	appexplain "github.com/sufield/stave/internal/app/explain"
	"github.com/sufield/stave/internal/app/narrative"
	findingtrace "github.com/sufield/stave/internal/app/trace"
	"github.com/sufield/stave/internal/controldata"
	"github.com/sufield/stave/internal/core/asset"
	"github.com/sufield/stave/internal/core/capabilities"
	appcontracts "github.com/sufield/stave/internal/core/contracts"
	policy "github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/internal/core/evaluation"
	"github.com/sufield/stave/internal/core/evaluation/diagnosis"
	"github.com/sufield/stave/internal/core/evaluation/remediation"
	"github.com/sufield/stave/internal/core/kernel"
	"github.com/sufield/stave/internal/core/ports"
	corereport "github.com/sufield/stave/internal/core/report"
	"github.com/sufield/stave/internal/platform/crypto"
)

// Types behind the `stave diagnose`, `stave explain` and
// `stave diagnose trace` commands.
type (
	// ObservationRepository loads observation snapshots from a directory.
	ObservationRepository = appcontracts.ObservationRepository
	// Clock supplies the evaluation time.
	Clock = ports.Clock
	// Sanitizer rewrites infrastructure identifiers for safe sharing.
	Sanitizer = kernel.Sanitizer
	// ObservationSnapshot is one obs.v0.1 snapshot.
	ObservationSnapshot = asset.Snapshot

	// DiagnosticEngine analyzes controls, observations and an optional
	// prior evaluation to explain unexpected results.
	DiagnosticEngine = appdiagnose.DiagnosticEngine
	// DiagnoseAuditRequest configures DiagnosticEngine.Analyze.
	DiagnoseAuditRequest = appdiagnose.AuditRequest
	// FindingInspectionRequest configures DiagnosticEngine.InspectViolation.
	FindingInspectionRequest = appdiagnose.InspectionRequest
	// DiagnosisReport is the result of DiagnosticEngine.Analyze.
	DiagnosisReport = diagnosis.Report
	// DiagnosisReadiness is the template view of a [DiagnosisReport].
	DiagnosisReadiness = corereport.Readiness

	// FindingDetail is the single-finding deep dive.
	FindingDetail = evaluation.FindingDetail
	// FindingTrace is the predicate trace attached to a [FindingDetail].
	FindingTrace = evaluation.FindingTrace
	// FindingControlSummary describes the control of a [FindingDetail].
	FindingControlSummary = evaluation.FindingControlSummary
	// FindingAssetSummary describes the asset of a [FindingDetail].
	FindingAssetSummary = evaluation.FindingAssetSummary
	// FindingEvidence is the evidence recorded for a finding.
	FindingEvidence = evaluation.Evidence
	// FindingRemediationPlan is the machine-readable fix plan for a finding.
	FindingRemediationPlan = evaluation.RemediationPlan
	// RemediationSpec is the remediation guidance from a control definition.
	RemediationSpec = policy.RemediationSpec

	// PredicateTraceResult is the result of [TracePredicate]; it renders
	// itself as JSON or text.
	PredicateTraceResult = evaluation.TraceRenderer

	// ExplainResult describes how a control evaluates.
	ExplainResult = appcontracts.ExplainResult
	// ControlFinder looks up one control by ID.
	ControlFinder = appexplain.ControlFinder

	// RemediationFinding is one finding in an evaluation document.
	RemediationFinding = remediation.Finding
	// NarrativePlaybook is the narrative explanation of one finding.
	NarrativePlaybook = narrative.Playbook
	// NarrativeSections are the prose sections of a [NarrativePlaybook].
	NarrativeSections = narrative.NarrativeSections
	// NarrativeChainContext describes the chains a finding belongs to.
	NarrativeChainContext = narrative.ChainContext
	// NarrativeSteps are the ordered remediation steps of a playbook.
	NarrativeSteps = narrative.Steps
)

// Diagnosis scenarios accepted by [FilterDiagnosisReport].
const (
	DiagnosisScenarioExpectedNone      = diagnosis.ScenarioExpectedNone
	DiagnosisScenarioViolationEvidence = diagnosis.ScenarioViolationEvidence
	DiagnosisScenarioEmptyFindings     = diagnosis.ScenarioEmptyFindings
)

// ParseControlID validates s as a control ID.
func ParseControlID(s string) (ControlID, error) { return kernel.NewControlID(s) } //nolint:wrapcheck // thin facade pass-through; preserve the callee's error text

// NewDiagnosticEngine returns a diagnostic engine over the given
// repositories. An empty controls source falls back to the built-in catalog.
func NewDiagnosticEngine(obsRepo ObservationRepository, ctlRepo ControlRepository) (*DiagnosticEngine, error) {
	engine, err := appdiagnose.NewEngine(obsRepo, ctlRepo)
	if err != nil {
		return nil, err //nolint:wrapcheck // thin facade pass-through; preserve the callee's error text
	}
	engine.BuiltinCatalog = builtinControls
	return engine, nil
}

// NewDiagnoseAuditRequest builds an audit request that evaluates
// predicates with the CEL engine.
func NewDiagnoseAuditRequest(controlsDir, observationsDir string, maxUnsafe time.Duration, clock Clock) (DiagnoseAuditRequest, error) {
	celEval, err := cel.NewPredicateEval()
	if err != nil {
		return DiagnoseAuditRequest{}, fmt.Errorf("create CEL evaluator: %w", err)
	}
	return DiagnoseAuditRequest{
		PolicySource:      controlsDir,
		ObservationSource: observationsDir,
		SLAThreshold:      maxUnsafe,
		Clock:             clock,
		PredicateParser:   ctlyaml.ParsePredicate,
		PredicateEval:     celEval,
	}, nil
}

// LoadDiagnoseBaseline loads a prior evaluation into req.BaselineReport.
// path "-" reads stdin; an empty path leaves the request unchanged.
func LoadDiagnoseBaseline(req *DiagnoseAuditRequest, path string, stdin io.Reader) error {
	loader := &evaljson.Loader{}
	switch {
	case path == "-":
		result, err := loader.LoadFromReader(stdin, "stdin")
		if err != nil {
			return fmt.Errorf("load evaluation from stdin: %w", err)
		}
		req.BaselineReport = result
	case path != "":
		result, err := loader.LoadFromFile(path)
		if err != nil {
			return fmt.Errorf("load evaluation from %q: %w", path, err)
		}
		req.BaselineReport = result
	}
	return nil
}

// SanitizeDiagnosisReport returns a copy of r with identifiers sanitized.
func SanitizeDiagnosisReport(s Sanitizer, r *DiagnosisReport) *DiagnosisReport {
	return appdiagnose.SanitizeDiagnosisReport(s, r)
}

// FilterDiagnosisReport keeps only issues matching the scenario names
// in cases and whose signal contains signalContains. It may return nil
// when nothing remains.
func FilterDiagnosisReport(r *DiagnosisReport, cases []string, signalContains string) *DiagnosisReport {
	return appdiagnose.Filter{
		Cases:          appdiagnose.ToScenarios(cases),
		SignalContains: signalContains,
	}.Apply(r)
}

// NewFindingInspectionRequest builds the request for a single-finding
// deep dive, with CEL predicate tracing.
func NewFindingInspectionRequest(audit DiagnoseAuditRequest, controlID ControlID, assetID string) FindingInspectionRequest {
	return FindingInspectionRequest{
		AuditReq:     audit,
		TargetPolicy: controlID,
		TargetAsset:  asset.ID(assetID),
		TraceBuilder: &findingtrace.Builder{Tracer: cel.Tracer{}},
		IDGen:        crypto.NewHasher(),
	}
}

// NewDiagnosisReadiness returns the template view of r.
func NewDiagnosisReadiness(r *DiagnosisReport) *DiagnosisReadiness {
	return corereport.NewReadiness(r)
}

// WriteDiagnosisJSON writes r as JSON.
func WriteDiagnosisJSON(w io.Writer, r *DiagnosisReport) error { return outjson.WriteDiagnosis(w, r) } //nolint:wrapcheck // thin facade pass-through; preserve the callee's error text

// WriteDiagnosisText writes r as text; label formats each severity label.
func WriteDiagnosisText(w io.Writer, r *DiagnosisReport, label func(level, msg string) string) error {
	return outtext.WriteDiagnosisReport(w, r, label) //nolint:wrapcheck // thin facade pass-through; preserve the callee's error text
}

// WriteFindingDetailText writes d as text.
func WriteFindingDetailText(w io.Writer, d *FindingDetail) error {
	return outtext.WriteFindingDetail(w, d) //nolint:wrapcheck // thin facade pass-through; preserve the callee's error text
}

// ExplainControlWith explains the control id found through finder in controlsDir.
func ExplainControlWith(ctx context.Context, finder ControlFinder, id ControlID, controlsDir string) (ExplainResult, error) {
	return (&appexplain.Explainer{Finder: finder}).Run(ctx, appexplain.Input{ //nolint:wrapcheck // thin facade pass-through; preserve the callee's error text
		ControlID:   id,
		ControlsDir: controlsDir,
	})
}

// WriteExplainText writes an explain result as text.
func WriteExplainText(w io.Writer, r ExplainResult) error { return outtext.WriteExplainText(w, r) } //nolint:wrapcheck // thin facade pass-through; preserve the callee's error text

// TracePredicate evaluates control against the asset assetID in snapshot
// and returns a step-by-step predicate trace. sourcePath labels the snapshot.
func TracePredicate(control *ControlDefinition, snapshot *ObservationSnapshot, assetID, sourcePath string) (PredicateTraceResult, error) {
	tracer := &policytrace.PolicyTracer{Tracer: cel.Tracer{}}
	return tracer.Trace(&policytrace.TraceRequest{ //nolint:wrapcheck // thin facade pass-through; preserve the callee's error text
		Control:    *control,
		Snapshot:   snapshot,
		TargetID:   asset.ID(assetID),
		SourcePath: sourcePath,
	})
}

// LoadChainsFromDir loads chain definitions from dir, validated against
// the built-in capability registry.
func LoadChainsFromDir(dir string) ([]ChainDefinition, error) {
	return ctlyaml.LoadChains(dir, capabilities.Builtin()) //nolint:wrapcheck // thin facade pass-through; preserve the callee's error text
}

// NarrativeControlIndex indexes the raw embedded control files by ID for
// narrative metadata. A load failure is logged and yields a partial index.
func NarrativeControlIndex() map[ControlID]*ControlDefinition {
	controls, err := ctlbuiltin.NewControlStore(controldata.FS, ".").All()
	if err != nil {
		slog.Warn("control metadata unavailable for narrative", "error", err)
	}
	m := make(map[ControlID]*ControlDefinition, len(controls))
	for i := range controls {
		m[controls[i].ID] = &controls[i]
	}
	return m
}

// BuildNarrativePlaybook assembles the narrative playbook for finding.
// ctl may be nil; all is every finding in the evaluation, used for
// chain member status.
func BuildNarrativePlaybook(finding *RemediationFinding, ctl *ControlDefinition, chains []ChainDefinition, all []RemediationFinding) NarrativePlaybook {
	return narrative.BuildPlaybook(&narrative.Input{
		Finding:     *finding,
		Control:     ctl,
		ChainDefs:   chains,
		AllFindings: all,
	})
}
