// Package validatecmd is the engine behind `stave lint` (and the
// validate facade in pkg/stave). It owns the load -> compute -> render
// pipeline so the command stays a thin shell. cli/ui-bound formatting
// (severity labels, template execution) is injected as callbacks because
// pkg/stave cannot import internal/cli/ui.
package validatecmd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"time"

	"github.com/sufield/stave/internal/adapters/controls/controlset"

	stavecel "github.com/sufield/stave/internal/adapters/cel"
	ctlbuiltin "github.com/sufield/stave/internal/adapters/controls/builtin"
	ctlyaml "github.com/sufield/stave/internal/adapters/controls/yaml"
	"github.com/sufield/stave/internal/adapters/observations"
	builtinpredicate "github.com/sufield/stave/internal/adapters/predicate"
	"github.com/sufield/stave/internal/app/staleness"
	appvalidation "github.com/sufield/stave/internal/app/validation"
	"github.com/sufield/stave/internal/collectorcontract"
	"github.com/sufield/stave/internal/core/asset"
	appcontracts "github.com/sufield/stave/internal/core/contracts"
	policy "github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/internal/core/diag"
	"github.com/sufield/stave/internal/core/kernel"
)

// LabelFunc formats a severity label for text output. Backed command-side by
// ui.SeverityLabel; passed across the facade so this engine avoids cli/ui.
type LabelFunc = func(level, message string, w io.Writer) string

// TemplateFunc renders a report through a template file. Backed command-side
// by ui.ExecuteTemplate.
type TemplateFunc = func(w io.Writer, templatePath string, data any) error

// Request is the parsed input for project validation. Every field is a
// primitive so the command constructs it without touching internal packages.
type Request struct {
	Controls        controlset.Spec
	ObservationsDir string
	MaxUnsafe       string
	EvalTime        string
	Sanitize        bool
	Strict          bool
	FixHints        bool
	ShowAll         bool // show all warnings instead of capping at 2
	Format          string
	Template        string
	AssertRecent    string
	Check           []string
}

// Result is the rendered outcome of project validation.
type Result struct {
	// Output is the fully rendered report (text/json/template).
	Output []byte
	// ExitErr is the validation verdict: contracts.ErrValidationFailed,
	// contracts.ErrValidationWarnings, or nil. The command returns it so the
	// global exit-code map produces the right code.
	ExitErr error
	// StaleErr, when set, means --assert-recent tripped (or its duration
	// failed to parse); the command wraps it in ui.UserError (exit 2).
	StaleErr error
}

// renderFormatStr resolves the effective renderer key: a non-empty template
// path overrides the format string, matching the command's pre-facade logic.
func renderFormatStr(format, template string) string {
	if template != "" {
		return template
	}
	return format
}

// Run executes project validation: parse params, run the core validation
// against the embedded builtin-catalog fallback, fold in pack-config issues,
// render to bytes, and apply the optional staleness assertion.
func Run(ctx context.Context, req Request, label LabelFunc, tmpl TemplateFunc) (Result, error) {
	var buf bytes.Buffer
	rep := &Reporter{
		Writer:   &buf,
		Format:   renderFormatStr(req.Format, req.Template),
		Strict:   req.Strict,
		FixHints: req.FixHints,
		ShowAll:  req.ShowAll,
		Label:    label,
		Template: tmpl,
	}
	hc := hintContext{ControlsDir: req.Controls.Path(), ObservationsDir: req.ObservationsDir}

	params := parseParams(req)
	if len(params.issues) > 0 {
		// Flag parsing itself produced diagnostic issues — render only those.
		result := &appvalidation.Report{Diagnostics: &diag.Assessment{Findings: params.issues}}
		if err := rep.Write(result, hc); err != nil {
			return Result{}, err
		}
		return Result{Output: buf.Bytes(), ExitErr: rep.ExitStatus(result)}, nil
	}

	result, err := executeValidateRun(ctx, req, params)
	if err != nil {
		return Result{}, err
	}

	if req.Sanitize && result.Diagnostics != nil {
		for i := range result.Diagnostics.Findings {
			r := &result.Diagnostics.Findings[i].Resource
			if id, ok := r.Get("asset_id"); ok {
				r.SetSensitive("asset_id", id)
			}
		}
	}
	if err := rep.Write(result, hc); err != nil {
		return Result{}, err
	}

	// Contract check (--check collector-contract).
	var contractReport *collectorcontract.Report
	if slices.Contains(req.Check, "collector-contract") {
		cr, cerr := runContractCheck(ctx, req, &buf, rep)
		if cerr != nil {
			return Result{}, cerr
		}
		contractReport = cr
	}

	res := Result{Output: buf.Bytes()}

	// Staleness check: --assert-recent. Output is already rendered above; a
	// stale result becomes a command-side UserError after the report prints.
	if req.AssertRecent != "" {
		stale, err := checkStaleness(ctx, req, params)
		if err != nil {
			return Result{}, err
		}
		if stale != nil {
			res.StaleErr = stale
			return res, nil //nolint:nilerr // the caller reports StaleErr after the output.
		}
	}

	res.ExitErr = rep.ExitStatus(result)

	// Contract violations override exit status.
	if contractReport != nil {
		if contractReport.HasViolations() {
			res.ExitErr = fmt.Errorf("determine exit status: %w", appcontracts.ErrValidationFailed)
		} else if req.Strict && contractReport.HasWarnings() && res.ExitErr == nil {
			res.ExitErr = fmt.Errorf("determine exit status: %w", appcontracts.ErrValidationWarnings)
		}
	}

	return res, nil
}

// validateParams holds the parsed domain values from the raw request strings.
type validateParams struct {
	maxUnsafe *time.Duration
	nowTime   time.Time
	issues    []diag.Finding
}

// parseParams converts the raw max-unsafe/now strings into structured values,
// recording a diagnostic finding (instead of failing) when a value is invalid.
// Mirrors compose.ResolveDurationDiag / ResolveNowDiag, which stay command-side
// for other callers.
func parseParams(req Request) validateParams {
	var p validateParams

	dur, err := kernel.ParseDuration(req.MaxUnsafe)
	if err != nil {
		issue := diag.NewFinding(diag.RuleInvalidMaxUnsafe).
			Error().
			Remediation("Use format like 168h, 7d, or 1d12h").
			FixCommand("stave lint --max-unsafe 168h").
			Attribute("value", req.MaxUnsafe).
			SensitiveAttribute("error", err.Error()).
			Build()
		p.issues = append(p.issues, issue)
	} else {
		p.maxUnsafe = &dur
	}

	if req.EvalTime != "" {
		t, perr := time.Parse(time.RFC3339, req.EvalTime)
		if perr != nil {
			issue := diag.NewFinding(diag.RuleInvalidNowTime).
				Error().
				Remediation("Use RFC3339 format").
				FixCommand("stave lint --eval-time 2026-01-15T00:00:00Z").
				Attribute("value", req.EvalTime).
				SensitiveAttribute("error", perr.Error()).
				Build()
			p.issues = append(p.issues, issue)
		} else {
			p.nowTime = t
		}
	}

	return p
}

// executeValidateRun builds the validation dependencies from the request paths
// and runs the core validation. Equivalent to the command's pre-facade
// executeValidateRun, but self-constructs the repositories (matching
// stave.Validate) instead of receiving cmd/cmdutil/compose factories.
func executeValidateRun(ctx context.Context, req Request, params validateParams) (*appvalidation.Report, error) {
	// Lint every control file first, so one run reports the problems in
	// all of them; a listing error is left for the loader below to report.
	var controlFindings []diag.Finding
	if dirs := req.Controls.Dirs(); len(dirs) > 0 {
		for _, dir := range dirs {
			fs, err := lintControlsDir(ctx, dir)
			if errors.Is(err, errBuiltinControl) {
				return nil, err
			}
			if err == nil {
				controlFindings = append(controlFindings, fs...)
			}
		}
		lint := &diag.Assessment{Findings: controlFindings}
		if lint.Failed() {
			return &appvalidation.Report{Diagnostics: lint}, nil
		}
	}
	obsLoader := observations.NewObservationLoader()
	ctlLoader := controlset.Repository{Spec: req.Controls}
	celEval, err := stavecel.NewPredicateEval()
	if err != nil {
		return nil, fmt.Errorf("failed to init CEL evaluator: %w", err)
	}

	runner := appvalidation.NewRun(obsLoader, ctlLoader)
	runner.BuiltinCatalog = builtinCatalog
	cfg := appvalidation.Config{
		ControlsDir:     req.Controls.Path(),
		ObservationsDir: req.ObservationsDir,
		EvalTimeRaw:     params.nowTime,
		SanitizePaths:   req.Sanitize,
		PredicateParser: ctlyaml.ParsePredicate,
		PredicateEval:   celEval,
	}
	if params.maxUnsafe != nil {
		cfg.MaxUnsafeDuration = *params.maxUnsafe
	}
	if !req.Controls.BuiltinOnly() && len(req.Controls.Dirs()) < len(req.Controls.Sources) {
		ids, idErr := ctlbuiltin.ControlIDs()
		if idErr != nil {
			return nil, idErr //nolint:wrapcheck // already says what failed.
		}
		cfg.IsBuiltin = func(id kernel.ControlID) bool { _, ok := slices.BinarySearch(ids, id); return ok }
	}

	result, err := runner.Execute(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("execute validation: %w", err)
	}
	if len(controlFindings) > 0 {
		if result.Diagnostics == nil {
			result.Diagnostics = diag.NewAssessment()
		}
		result.Diagnostics.RecordAll(controlFindings)
	}
	return result, nil
}

// checkStaleness loads snapshots and applies the --assert-recent threshold to
// each collector. stale says who is too old, or that the duration is malformed;
// both are exit 2.
func checkStaleness(ctx context.Context, req Request, params validateParams) (stale, err error) {
	threshold, parseErr := time.ParseDuration(req.AssertRecent)
	if parseErr != nil {
		return fmt.Errorf("parse --assert-recent: %w", parseErr), nil
	}
	now := time.Now().UTC()
	if params.nowTime != (time.Time{}) {
		now = params.nowTime
	}
	repo := observations.NewObservationLoader()
	loaded, err := repo.LoadSnapshots(ctx, req.ObservationsDir)
	if err != nil {
		return nil, fmt.Errorf("load snapshots for staleness check: %w", err)
	}
	return staleness.RequireRecent(loaded.Snapshots, threshold, now), nil //nolint:wrapcheck // names the flag and carries the fix.
}

// runContractCheck loads observations and validates them against the embedded
// collector contract. The rendered output is appended to buf.
func runContractCheck(ctx context.Context, req Request, buf *bytes.Buffer, rep *Reporter) (*collectorcontract.Report, error) {
	contract, err := collectorcontract.Load()
	if err != nil {
		return nil, fmt.Errorf("load collector contract: %w", err)
	}

	repo := observations.NewObservationLoader()
	loaded, err := repo.LoadSnapshots(ctx, req.ObservationsDir)
	if err != nil {
		return nil, fmt.Errorf("load observations for contract check: %w", err)
	}

	report := collectorcontract.ValidateSnapshots(loaded.Snapshots, contract, contractLookups())

	if err := writeContractReport(buf, report, rep.Format, req.FixHints); err != nil {
		return nil, err
	}

	return report, nil
}

// writeContractReport appends the contract check section to the output buffer.
func writeContractReport(w io.Writer, r *collectorcontract.Report, format string, fixHints bool) error {
	if err := collectorcontract.WriteReport(w, r, format, fixHints); err != nil {
		return fmt.Errorf("render contract report: %w", err)
	}
	return nil
}

// ValidateContentContract runs the collector contract against raw observation
// data (single-file mode). Parses the observation, validates, renders output.
func ValidateContentContract(ctx context.Context, data []byte, format string, fixHints bool) (Result, error) {
	loader := observations.NewObservationLoader()
	snap, err := loader.LoadSnapshotFromReader(ctx, bytes.NewReader(data), "stdin")
	if err != nil {
		return Result{}, fmt.Errorf("parse observation for contract check: %w", err)
	}

	contract, err := collectorcontract.Load()
	if err != nil {
		return Result{}, fmt.Errorf("load collector contract: %w", err)
	}

	report := collectorcontract.ValidateSnapshots([]asset.Snapshot{snap}, contract, contractLookups())

	var buf bytes.Buffer
	if err := writeContractReport(&buf, report, format, fixHints); err != nil {
		return Result{}, err
	}

	var exitErr error
	if report.HasViolations() {
		exitErr = fmt.Errorf("collector contract: %w", appcontracts.ErrValidationFailed)
	}
	return Result{Output: buf.Bytes(), ExitErr: exitErr}, nil
}

// ContractViolationCount loads observations and returns the number of fields
// with the wrong type. Used by apply's pre-flight warning: a wrong type breaks
// controls silently, while a field not collected already makes the controls
// that read it inconclusive.
func ContractViolationCount(ctx context.Context, obsDir string) (int, error) {
	contract, err := collectorcontract.Load()
	if err != nil {
		return 0, fmt.Errorf("load collector contract: %w", err)
	}
	repo := observations.NewObservationLoader()
	loaded, err := repo.LoadSnapshots(ctx, obsDir)
	if err != nil {
		return 0, fmt.Errorf("load observations for contract check: %w", err)
	}
	report := collectorcontract.ValidateSnapshots(loaded.Snapshots, contract, contractLookups())
	return report.WrongType, nil
}

// builtinCatalog loads the embedded builtin control catalog with the standard
// alias resolver — the "--controls absent" fallback. Equivalent to
// pkg/stave.builtinControls.
func builtinCatalog() ([]policy.ControlDefinition, error) {
	controls, err := builtinStore().All()
	if err != nil {
		return nil, fmt.Errorf("load builtin controls: %w", err)
	}
	return controls, nil
}

func builtinStore() *ctlbuiltin.ControlStore {
	return ctlbuiltin.NewControlStore(
		ctlbuiltin.EmbeddedFS(), "embedded",
		ctlbuiltin.WithAliasResolver(builtinpredicate.ResolverFunc()),
	)
}
