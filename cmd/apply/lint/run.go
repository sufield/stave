package lint

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"

	applyops "github.com/sufield/stave/internal/cli/ops/apply"
	exemptops "github.com/sufield/stave/internal/cli/ops/exempt"
	"github.com/sufield/stave/internal/cli/ui"
)

// Input is the per-run payload for the validate command. All cobra-owned
// values (io, format, global flags) are resolved at the RunE boundary so
// runValidate and its helpers stay off the cobra import graph and the
// command imports only pkg/stave, cmd/cmdutil, and the exempt CLI helpers.
type Input struct {
	Stdin    io.Reader
	Out      io.Writer
	Stderr   io.Writer
	Format   string
	Quiet    bool
	Sanitize bool
	ShowAll  bool
	Rt       *ui.Runtime
	Opts     *options
}

// runValidate is the primary entry point invoked from RunE.
func runValidate(ctx context.Context, in Input) error {
	in.Opts.logEnvironment()
	in.Rt.Quiet = in.Quiet

	if in.Opts.ExemptFile != "" {
		return runLintExemptions(in)
	}
	if in.Opts.InputPath != "" {
		return runValidateSingleFile(ctx, in)
	}
	return runValidateProject(ctx, in)
}

// runValidateProject validates the controls/observations project through the
// pkg/stave facade and applies the result (output, staleness, exit, hint).
func runValidateProject(ctx context.Context, in Input) error {
	done := in.Rt.BeginProgress("validate artifacts")
	res, err := applyops.ValidateProject(ctx, applyops.ValidateProjectRequest{
		Controls:        in.Opts.spec,
		ObservationsDir: in.Opts.Observations,
		MaxUnsafe:       in.Opts.MaxUnsafeDuration,
		EvalTime:        in.Opts.EvalTimeRaw,
		Sanitize:        in.Sanitize,
		Strict:          in.Opts.Strict,
		FixHints:        in.Opts.FixHints,
		ShowAll:         in.ShowAll,
		Format:          in.Format,
		Template:        in.Opts.Template,
		AssertRecent:    in.Opts.AssertRecent,
		Check:           in.Opts.Check,
	}, ui.SeverityLabel, ui.ExecuteTemplate)
	done()

	if err != nil {
		return err //nolint:wrapcheck // facade already wrapped; preserve exit codes.
	}

	if _, werr := in.Out.Write(res.Output); werr != nil {
		return fmt.Errorf("write validation output: %w", werr)
	}

	// Staleness (--assert-recent) trips after the report prints, mapping to
	// exit 2 via UserError — matching the command's pre-facade behavior.
	if res.StaleErr != nil {
		return &ui.UserError{Err: res.StaleErr}
	}

	if res.ExitErr == nil && !in.Quiet {
		hint := "stave apply --observations " + in.Opts.Observations
		if c := in.Opts.spec.Path(); c != "" {
			hint = fmt.Sprintf("stave apply --controls %s --observations %s", c, in.Opts.Observations)
		}
		ui.WriteHint(in.Stderr, hint)
	}
	return res.ExitErr
}

// runValidateSingleFile validates a single input document (the --in path).
func runValidateSingleFile(ctx context.Context, in Input) error {
	if fi, serr := os.Stat(in.Opts.InputPath); serr == nil && fi.IsDir() {
		return runValidateControlsDir(ctx, in)
	}
	data, source, err := ui.ReadInput(in.Stdin, in.Opts.InputPath)
	if err != nil {
		return ui.FileError("read", source, err)
	}

	kind := ""
	if in.Opts.Kind != "" {
		canonical, kerr := normalizeKind(in.Opts.Kind)
		if kerr != nil {
			return kerr
		}
		kind = canonical
	}

	res, err := applyops.ValidateContent(
		data, source, kind, in.Opts.SchemaVersion, in.Opts.Strict,
		in.Format, in.Opts.Template, in.Opts.FixHints, in.ShowAll,
		in.Opts.spec.Path(), in.Opts.Observations,
		ui.SeverityLabel, ui.ExecuteTemplate,
	)
	if err != nil {
		return fmt.Errorf("validation failed for %q: %w", source, err)
	}

	if _, werr := in.Out.Write(res.Output); werr != nil {
		return fmt.Errorf("write validation output: %w", werr)
	}

	if slices.Contains(in.Opts.Check, "collector-contract") && isObservationKind(kind) {
		ccRes, cerr := applyops.ValidateContentContract(ctx, data, in.Format, in.Opts.FixHints)
		if cerr != nil {
			return fmt.Errorf("contract check: %w", cerr)
		}
		if _, werr := in.Out.Write(ccRes.Output); werr != nil {
			return fmt.Errorf("write contract output: %w", werr)
		}
		if ccRes.ExitErr != nil {
			return ccRes.ExitErr //nolint:wrapcheck // facade exit-code sentinel.
		}
	}

	if res.ExitErr != nil && !in.Sanitize {
		fmt.Fprintf(in.Stderr, "These problems are in %s.\n", source)
	}
	return res.ExitErr //nolint:wrapcheck // facade exit-code sentinel; preserve mapping.
}

// runValidateControlsDir lints every control file in the --in folder.
func runValidateControlsDir(ctx context.Context, in Input) error {
	if in.Opts.Kind != "" {
		if kind, err := normalizeKind(in.Opts.Kind); err != nil || kind != "control" {
			return &ui.UserError{Err: fmt.Errorf("--in %s is a folder: only --kind control can be linted by folder; pass one file for --kind %s", in.Opts.InputPath, in.Opts.Kind)}
		}
	}
	res, err := applyops.ValidateControlsDir(ctx, in.Opts.InputPath, in.Opts.Strict,
		in.Format, in.Opts.Template, in.Opts.FixHints, in.ShowAll, ui.SeverityLabel, ui.ExecuteTemplate)
	if err != nil {
		return &ui.UserError{Err: err}
	}
	if _, werr := in.Out.Write(res.Output); werr != nil {
		return fmt.Errorf("write validation output: %w", werr)
	}
	return res.ExitErr //nolint:wrapcheck // facade exit-code sentinel; preserve mapping.
}

func isObservationKind(kind string) bool {
	return kind == "observation" || kind == ""
}

// runLintExemptions checks the risk-acceptance file for required fields,
// date formats and structure. Overdue reviews are warnings, or errors with
// --strict.
func runLintExemptions(in Input) error {
	// The library reads a missing acceptance file as empty; a file named
	// for linting must exist.
	if _, err := os.Stat(in.Opts.ExemptFile); err != nil {
		return ui.FileError("read acceptance file", in.Opts.ExemptFile, err)
	}
	result, err := exemptops.ValidateAcceptances(in.Opts.ExemptFile)
	if err != nil {
		// It only reads and parses the user's file: any failure is an input error.
		return &ui.UserError{Err: err}
	}
	w := in.Out
	if result.HasNoIssues() {
		if _, werr := fmt.Fprintln(w, "Acceptance file is valid."); werr != nil {
			return fmt.Errorf("write output: %w", werr)
		}
		return nil
	}
	for _, e := range result.Errors {
		if _, werr := fmt.Fprintf(w, "  ERROR: %s\n", e); werr != nil {
			return fmt.Errorf("write output: %w", werr)
		}
	}
	for i, warn := range result.Warnings {
		if i >= 2 && !in.ShowAll {
			if _, werr := fmt.Fprintf(w, "  ... %d more warnings (use --all to see all)\n", len(result.Warnings)-2); werr != nil {
				return fmt.Errorf("write output: %w", werr)
			}
			break
		}
		if _, werr := fmt.Fprintf(w, "  WARNING: %s\n", warn); werr != nil {
			return fmt.Errorf("write output: %w", werr)
		}
	}
	if !result.IsValid(in.Opts.Strict) {
		return &ui.UserError{Err: errors.New("acceptance file failed lint")}
	}
	return nil
}
