package apply

import (
	"errors"
	"fmt"
	"io"

	applyops "github.com/sufield/stave/internal/cli/ops/apply"
	"github.com/sufield/stave/internal/cli/ui"
	"github.com/sufield/stave/pkg/stave"
)

// Gate signal values returned by the standard evaluation facade (mirrors
// evaluation.EnforcementLevel without importing the engine package).
const (
	gateAllow    = "ALLOW"
	gateAdvisory = "ADVISORY"
)

// Reporter handles the visual presentation of evaluation and readiness
// results to the user. It writes structured output to Stdout and
// progress/hint messages to Stderr.
type Reporter struct {
	Stdout  io.Writer
	Stderr  io.Writer
	Runtime *ui.Runtime
	Quiet   bool
	// WarningsInReport: see StandardIO.
	WarningsInReport bool
}

// NewReporter constructs a Reporter from the standard CLI IO bundle.
// Centralises the (Stdout / Stderr / Runtime / Quiet) wiring so the
// run-mode dispatch sites stop carrying the four-field literal —
// they pass StandardIO + Runtime and let the constructor extract the
// quiet flag from the bundle.
func NewReporter(sio StandardIO, rt *ui.Runtime) *Reporter {
	return &Reporter{
		Stdout:           sio.Stdout,
		Stderr:           sio.Stderr,
		Runtime:          rt,
		Quiet:            sio.Quiet,
		WarningsInReport: sio.WarningsInReport,
	}
}

// Emit writes a single line to w when the reporter is not in quiet
// mode. Centralises the (!r.Quiet) guard that ReportApply /
// ReportPlan used to repeat at every Fprintln site.
// nil receiver and quiet receivers swallow output silently so callers
// can stop nil-checking.
func (r *Reporter) Emit(w io.Writer, msg string) {
	if r == nil || r.Quiet {
		return
	}
	_, _ = fmt.Fprintln(w, msg)
}

// ReportApply prints the outcome of an evaluation and returns an error when
// the gate decision (precomputed by applyops.EvaluateStandard) indicates a block.
// The summary message + advisory/block hint plumbing are composed from the
// primitive StandardResult; the diagnose hint + next steps are built
// command-side from the security state and resolved dirs.
func (r *Reporter) ReportApply(res applyops.StandardResult) error {
	// --quiet hides "No violations found", but not what makes that unsafe to believe.
	warn := func(msg string) {
		if r != nil && !r.WarningsInReport {
			_, _ = fmt.Fprintln(r.Stderr, msg)
		}
	}
	switch {
	case res.SummaryMessage == "":
	case res.Gate == gateAdvisory:
		warn(res.SummaryMessage)
	default:
		r.Emit(r.Stderr, res.SummaryMessage)
	}

	// The findings output is the result; unsolicited "Hint:" / "Next steps:"
	// chatter on every run is noise (and trained users to ignore stderr).
	// `stave diagnose` and the other follow-ups are documented in --help.
	if (res.Gate == gateAllow || res.Gate == gateAdvisory) && res.UnevaluatedCount > 0 {
		warn(fmt.Sprintf("%d asset(s) were not evaluated: no control in the catalog reads their configuration, "+
			"so a clean result says nothing about them. They are listed under unevaluated_assets in the JSON output. "+
			"Check that each asset's type and property paths match what a control expects "+
			"(stave diagnose control <control-id> shows the control's asset type and the fields it reads), "+
			"or add controls for those types.", res.UnevaluatedCount))
	}
	return gateViolations(res)
}

// gateViolations is the apply exit decision for every output mode (default,
// --all, --new-only), so they cannot disagree on the same data:
// ui.ErrViolationsFound for a block gate; otherwise ui.ErrIndeterminateOnly
// when some findings are indeterminate or some assets were not evaluated
// (exit 5: a clean result would say nothing about them); otherwise nil.
func gateViolations(res applyops.StandardResult) error {
	if res.Gate != gateAllow && res.Gate != gateAdvisory {
		return ui.ErrViolationsFound
	}
	if res.IndeterminateCount > 0 || res.UnevaluatedCount > 0 {
		return ui.ErrIndeterminateOnly
	}
	return nil
}

// decorateError maps domain-specific errors to user-facing remediation hints.
// This is presentation logic — it translates domain errors into CLI guidance
// using sentinel error matching via errors.Is.
func decorateError(err error) error {
	var hint error
	switch {
	case errors.Is(err, stave.ErrNoControls):
		hint = ui.ErrHintNoControls
	case errors.Is(err, stave.ErrNoSnapshots):
		hint = ui.ErrHintNoSnapshots
	case errors.Is(err, stave.ErrSchemaValidation):
		hint = ui.ErrHintSchemaValidation
	default:
		return err
	}
	return &ui.UserError{Err: ui.EvaluateErrorWithHint(ui.WithHint(err, hint))}
}
