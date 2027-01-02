package diagnose

import (
	"context"
	"fmt"
	"io"
	"time"

	"github.com/sufield/stave/internal/adapters/cel"
	ctlyaml "github.com/sufield/stave/internal/adapters/controls/yaml"
	evaljson "github.com/sufield/stave/internal/adapters/evaluation"
	"github.com/sufield/stave/internal/adapters/observations"
	outjson "github.com/sufield/stave/internal/adapters/output/json"
	outtext "github.com/sufield/stave/internal/adapters/output/text"
	appdiagnose "github.com/sufield/stave/internal/app/diagnose"
	policytrace "github.com/sufield/stave/internal/app/diagnose/trace"
	appexplain "github.com/sufield/stave/internal/app/explain"
	findingtrace "github.com/sufield/stave/internal/app/trace"
	"github.com/sufield/stave/internal/core/asset"
	appcontracts "github.com/sufield/stave/internal/core/contracts"
	policy "github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/internal/core/evaluation"
	"github.com/sufield/stave/internal/core/evaluation/diagnosis"
	"github.com/sufield/stave/internal/core/evaluation/engine"
	"github.com/sufield/stave/internal/core/kernel"
	corereport "github.com/sufield/stave/internal/core/report"
	"github.com/sufield/stave/internal/platform/crypto"
	"github.com/sufield/stave/internal/sanitize"
	"github.com/sufield/stave/pkg/stave"
)

// Types behind the `stave diagnose`, `stave diagnose control` and
// `stave diagnose trace` commands.
type (
	// ObservationRepository loads observation snapshots from a directory.
	ObservationRepository = appcontracts.ObservationRepository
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
)

// Diagnosis scenarios accepted by [FilterDiagnosisReport].
const (
	DiagnosisScenarioExpectedNone      = diagnosis.ScenarioExpectedNone
	DiagnosisScenarioViolationEvidence = diagnosis.ScenarioViolationEvidence
	DiagnosisScenarioEmptyFindings     = diagnosis.ScenarioEmptyFindings
)

// ParseControlID validates s as a control ID.
func ParseControlID(s string) (stave.ControlID, error) {
	id, err := kernel.NewControlID(s)
	if err != nil {
		return "", appcontracts.NewFixableError(err, "Write the ID in full, such as CTL.S3.PUBLIC.001.", "")
	}
	return id, nil
}

// NewDiagnosticEngine returns a diagnostic engine over the given
// repositories. An empty controls source falls back to the built-in catalog.
func NewDiagnosticEngine(obsRepo ObservationRepository, ctlRepo stave.ControlRepository) (*DiagnosticEngine, error) {
	engine, err := appdiagnose.NewEngine(obsRepo, ctlRepo)
	if err != nil {
		return nil, err //nolint:wrapcheck // thin facade pass-through; preserve the callee's error text
	}
	engine.BuiltinCatalog = stave.BuiltinControls
	return engine, nil
}

// NewDiagnoseAuditRequest builds an audit request that evaluates
// predicates with the CEL engine.
func NewDiagnoseAuditRequest(controlsDir, observationsDir string, maxUnsafe time.Duration, clock stave.Clock) (DiagnoseAuditRequest, error) {
	if files, err := observations.ListFiles(observationsDir); err == nil && len(files) == 0 {
		return DiagnoseAuditRequest{}, appcontracts.NewFixableError(fmt.Errorf("no snapshots in %s", observationsDir),
			"Give --observations the folder that holds the obs.v0.1 JSON files itself, not its parent.",
			"Without a snapshot there is nothing to diagnose.")
	}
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
			return err //nolint:wrapcheck // names stdin.
		}
		req.BaselineReport = result
	case path != "":
		result, err := loader.LoadFromFile(path)
		if err != nil {
			return err //nolint:wrapcheck // names the file and carries the fix.
		}
		req.BaselineReport = result
	}
	return nil
}

// SanitizeDiagnosisReport returns a copy of r with identifiers sanitized.
func SanitizeDiagnosisReport(s stave.Sanitizer, r *DiagnosisReport) *DiagnosisReport {
	return appdiagnose.SanitizeDiagnosisReport(s, r)
}

// SanitizeFindingDetail returns a copy of d with identifiers sanitized.
func SanitizeFindingDetail(s stave.Sanitizer, d *FindingDetail) *FindingDetail {
	return appdiagnose.SanitizeFindingDetail(s, d)
}

// NameAssets returns repo with every snapshot it loads added to the names
// that s masks.
func NameAssets(repo ObservationRepository, s *sanitize.Sanitizer) ObservationRepository {
	return namingRepository{repo, s}
}

type namingRepository struct {
	ObservationRepository
	sanitizer *sanitize.Sanitizer
}

func (r namingRepository) LoadSnapshots(ctx context.Context, dir string) (appcontracts.LoadResult, error) {
	res, err := r.ObservationRepository.LoadSnapshots(ctx, dir)
	r.sanitizer.AddNames(res.Snapshots...)
	return res, err //nolint:wrapcheck // decorator; preserve the callee's error text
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
func NewFindingInspectionRequest(audit DiagnoseAuditRequest, controlID stave.ControlID, assetID string) FindingInspectionRequest {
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
func ExplainControlWith(ctx context.Context, finder ControlFinder, id stave.ControlID, controlsDir string) (ExplainResult, error) {
	return (&appexplain.Explainer{Finder: finder}).Run(ctx, appexplain.Input{ //nolint:wrapcheck // thin facade pass-through; preserve the callee's error text
		ControlID:   id,
		ControlsDir: controlsDir,
	})
}

// WriteExplainText writes an explain result as text.
func WriteExplainText(w io.Writer, r ExplainResult) error { return outtext.WriteExplainText(w, r) } //nolint:wrapcheck // thin facade pass-through; preserve the callee's error text

// TracePredicate evaluates control against the asset assetID in snapshot
// and returns a step-by-step predicate trace, with names masked if s masks
// them. sourcePath labels the snapshot.
func TracePredicate(control *stave.ControlDefinition, snapshot *ObservationSnapshot, assetID, sourcePath string, s *sanitize.Sanitizer) (PredicateTraceResult, error) {
	tracer := &policytrace.PolicyTracer{Tracer: cel.Tracer{}}
	trace, err := tracer.Trace(&policytrace.TraceRequest{
		Control:    *control,
		Snapshot:   snapshot,
		TargetID:   asset.ID(assetID),
		SourcePath: sourcePath,
	})
	if err != nil {
		return nil, err //nolint:wrapcheck // thin facade pass-through; preserve the callee's error text
	}
	if err = addMissingFields(trace, control, snapshot, assetID); err != nil {
		return nil, err
	}
	if !s.MasksNames() {
		return trace, nil
	}
	masked, ok := trace.(interface{ Sanitize(kernel.IDSanitizer) })
	if !ok {
		return nil, fmt.Errorf("trace %T can't mask names", trace)
	}
	s.AddNames(*snapshot)
	masked.Sanitize(s)
	return trace, nil
}

// addMissingFields names the fields that leave the trace's result unknown, as
// the report does for an undecided check.
func addMissingFields(trace PredicateTraceResult, control *stave.ControlDefinition, snapshot *ObservationSnapshot, assetID string) error {
	result, ok := trace.(*cel.TraceResult)
	a, found := snapshot.FindAsset(assetID)
	if !ok || !found || result.Error != "" {
		return nil
	}
	eval, err := cel.NewPredicateEval()
	if err != nil {
		return fmt.Errorf("create CEL evaluator: %w", err)
	}
	for _, m := range engine.DataGap(control, a, eval, ctlyaml.ParsePredicate, snapshot.Identities) {
		result.MissingFields = append(result.MissingFields, m.DisplayProperty())
	}
	return nil
}
