package diagnose

import (
	"context"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/sufield/stave/cmd/cmdutil"
	"github.com/sufield/stave/cmd/cmdutil/compose"
	diagops "github.com/sufield/stave/internal/cli/ops/diagnose"
	"github.com/sufield/stave/internal/cli/ui"
	"github.com/sufield/stave/pkg/stave"
)

// Config holds the inputs for the diagnostic engine.
type Config struct {
	Controls          compose.ControlSpec
	ObservationsDir   string
	PreviousOutput    string
	MaxUnsafeDuration time.Duration
	Format            cmdutil.OutputFormat
	Quiet             bool
	Cases             []string
	SignalContains    string
	Template          string

	// Detail Mode — used by `diagnose finding` subcommand.
	ControlID string
	AssetID   string

	// IO streams
	Stdout io.Writer
	Stderr io.Writer
	Stdin  io.Reader

	// Dependencies resolved by the CLI layer.
	Clock     stave.Clock
	Sanitizer stave.Sanitizer
	// SanitizeIDs reports whether --sanitize was given; Sanitizer is always set.
	SanitizeIDs bool
}

// Runner orchestrates the diagnostic analysis.
type Runner struct {
	ObsRepo diagops.ObservationRepository
	CtlRepo stave.ControlRepository
	Clock   stave.Clock
}

// NewRunner initializes a runner with pre-built dependencies.
func NewRunner(obsRepo diagops.ObservationRepository, ctlRepo stave.ControlRepository, clock stave.Clock) *Runner {
	return &Runner{
		ObsRepo: obsRepo,
		CtlRepo: ctlRepo,
		Clock:   clock,
	}
}

// Run executes the standard diagnostic workflow.
func (r *Runner) Run(ctx context.Context, cfg Config) error {

	diagnoseRun, err := r.newDiagnosticEngine()
	if err != nil {
		return err
	}

	baseCfg, err := r.buildAuditRequest(cfg, cfg.MaxUnsafeDuration)
	if err != nil {
		return err
	}
	report, err := diagnoseRun.Analyze(ctx, baseCfg)
	if err != nil {
		return fmt.Errorf("analyze: %w", err)
	}

	if cfg.Sanitizer != nil && report != nil {
		report = diagops.SanitizeDiagnosisReport(cfg.Sanitizer, report)
	}
	report = diagops.FilterDiagnosisReport(report, cfg.Cases, cfg.SignalContains)
	// Guard before passing to the presenter: Filter.Apply may
	// return nil when every issue is filtered out (or the input
	// was nil to begin with), and RenderReport / report.Issues
	// would otherwise nil-panic. Mirrors the sanitizer guard
	// above. Nil here means "nothing to report" — exit 0.
	if report == nil {
		return nil
	}

	p := r.newPresenter(cfg)
	if err := p.RenderReport(report); err != nil {
		return err
	}
	if report.HasIssues() {
		return ui.ErrDiagnosticsFound
	}
	return nil
}

func (r *Runner) runDetailMode(ctx context.Context, cfg Config) error {
	diagnoseRun, err := r.newDiagnosticEngine()
	if err != nil {
		return err
	}

	baseCfg, err := r.buildAuditRequest(cfg, cfg.MaxUnsafeDuration)
	if err != nil {
		return err
	}
	targetCtlID, err := diagops.ParseControlID(cfg.ControlID)
	if err != nil {
		return fmt.Errorf("invalid control ID %q: %w", cfg.ControlID, err)
	}

	detail, err := diagnoseRun.InspectViolation(ctx, diagops.NewFindingInspectionRequest(baseCfg, targetCtlID, cfg.AssetID))

	if err != nil {
		err = fmt.Errorf("inspect violation: %w", err)
		if cfg.SanitizeIDs {
			err = maskedError{err, strings.ReplaceAll(err.Error(), cfg.AssetID, cfg.Sanitizer.ID(cfg.AssetID))}
		}
		return err
	}
	if cfg.SanitizeIDs {
		detail = diagops.SanitizeFindingDetail(cfg.Sanitizer, detail)
	}

	p := r.newPresenter(cfg)
	if err := p.RenderDetail(detail); err != nil {
		return err
	}
	// The gating exit code for the detail view is keyed on the output
	// format: see detailGatingError for the rationale.
	return detailGatingError(cfg.Format)
}

// maskedError is an error whose text doesn't show the asset ID.
type maskedError struct {
	error
	text string
}

func (e maskedError) Error() string { return e.text }
func (e maskedError) Unwrap() error { return e.error }

func (r *Runner) newDiagnosticEngine() (*diagops.DiagnosticEngine, error) {
	// The facade wires the built-in catalog loader so an absent
	// --controls falls back to the embedded catalog.
	engine, err := diagops.NewDiagnosticEngine(r.ObsRepo, r.CtlRepo)
	if err != nil {
		return nil, fmt.Errorf("create diagnostic engine: %w", err)
	}
	return engine, nil
}

func (r *Runner) buildAuditRequest(cfg Config, maxDuration time.Duration) (diagops.DiagnoseAuditRequest, error) {
	req, err := diagops.NewDiagnoseAuditRequest(cfg.Controls.String(), cfg.ObservationsDir, maxDuration, r.Clock)
	if err != nil {
		return diagops.DiagnoseAuditRequest{}, err //nolint:wrapcheck // facade already wraps with context
	}
	if err := diagops.LoadDiagnoseBaseline(&req, cfg.PreviousOutput, cfg.Stdin); err != nil {
		return diagops.DiagnoseAuditRequest{}, err //nolint:wrapcheck // facade already wraps with context
	}
	return req, nil
}

func (r *Runner) newPresenter(cfg Config) *Presenter {
	return &Presenter{
		W:        compose.ResolveStdout(cfg.Stdout, cfg.Quiet, cfg.Format),
		Format:   cfg.Format,
		Template: cfg.Template,
	}
}
