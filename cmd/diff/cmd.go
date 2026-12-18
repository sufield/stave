// Package diff implements `stave diff`, which compares a before and an
// after: two observation directories (evaluated with the same controls),
// or two evaluation JSON files. Both report resolved and new findings.
package diff

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/sufield/stave/cmd/cmdutil"
	"github.com/sufield/stave/cmd/cmdutil/cliflags"
	"github.com/sufield/stave/internal/cli/ui"
	"github.com/sufield/stave/internal/platform/metadata"
	"github.com/sufield/stave/pkg/stave"
)

// NewCmd builds the diff command.
func NewCmd(rt *ui.Runtime) *cobra.Command {
	opts := newOptions()

	cmd := &cobra.Command{
		Use:   "diff <before> <after>",
		Short: "Compare a before and an after: resolved, remaining and new findings",
		Long: `Diff compares a before and an after and reports which findings were
resolved, which remain, and which are new. What you pass picks the comparison:

  Two observation directories   Evaluates both with the same controls and
                                writes a verification report (JSON). Use it
                                after a fix to confirm it worked without
                                introducing new findings.
  Two evaluation JSON files     Compares the findings of two
                                ` + "`stave apply --format json`" + ` outputs, for
                                example main against a pull request.

Inputs:
  <before>, <after>   Two observation directories, or two evaluation JSON files

  Observation directories only:
  --controls, -i      Path to control definitions directory (default: controls)
  --max-unsafe        Maximum allowed unsafe duration
  --eval-time         Evaluation reference timestamp (RFC3339) for deterministic output

  Evaluation files only:
  --format, -f        Output format: json or text (default: json)
  --fail-on-new       Return exit code 3 when new findings are detected (default: true)

Outputs:
  stdout              The comparison report
  stderr              Error messages (if any)

Exit Codes:
  0   - Directories: all findings resolved. Files: no new findings
  2   - Input error
  3   - Directories: findings remain or were introduced. Files: new findings (with --fail-on-new)
  4   - Internal error
  130 - Interrupted (SIGINT)` + metadata.OfflineHelpSuffix,
		Example: `  # Did the fix work? Compare observations before and after remediation
  stave diff ./obs-before ./obs-after --controls ./controls \
    --eval-time 2026-01-15T00:00:00Z

  # Fail a pull request only on new findings
  stave diff main-evaluation.json pr-evaluation.json
  stave diff main-evaluation.json pr-evaluation.json --format text`,
		Args: cobra.ExactArgs(2),
		PreRunE: func(cmd *cobra.Command, args []string) error {
			opts.Before, opts.After = args[0], args[1]
			opts.resolveConfigDefaults(cmd)
			opts.normalize()
			if err := opts.resolveMode(cmd); err != nil {
				return err
			}
			return opts.validate()
		},
		RunE: func(cmd *cobra.Command, _ []string) error {
			if opts.mode == modeEvaluations {
				return runEvaluations(cmd, opts)
			}
			return runObservations(cmd, rt, opts)
		},
		Annotations:   map[string]string{cmdutil.AnnotationSanitizeAware: "true"},
		SilenceUsage:  true,
		SilenceErrors: true,
	}

	opts.BindFlags(cmd)
	return cmd
}

func runObservations(cmd *cobra.Command, rt *ui.Runtime, opts *options) error {
	gf := cliflags.GetGlobalFlags(cmd)

	out, hasViolations, err := stave.VerifyRemediation(cmd.Context(), stave.VerifyConfig{
		BeforeDir:   opts.Before,
		AfterDir:    opts.After,
		ControlsDir: opts.ControlsDir,
		MaxUnsafe:   opts.MaxUnsafeDuration,
		EvalTime:    opts.EvalTime,
		SanitizeIDs: gf.Sanitize,
		PathMode:    string(gf.PathMode),
		Progress:    rt.BeginProgress,
	})
	if err != nil {
		return err //nolint:wrapcheck // facade already wrapped; preserve exit 4.
	}

	if _, werr := cmd.OutOrStdout().Write(out); werr != nil {
		return fmt.Errorf("write verification report: %w", werr)
	}
	if hasViolations {
		return ui.ErrViolationsFound
	}
	return nil
}

func runEvaluations(cmd *cobra.Command, opts *options) error {
	renderer, rerr := NewRenderer(opts.Format)
	if rerr != nil {
		return &ui.UserError{Err: rerr}
	}
	resp, err := stave.CIDiffResult(cmd.Context(), opts.After, opts.Before, opts.FailOnNew)
	if err != nil {
		return err //nolint:wrapcheck // facade already wrapped ("run CI diff"); preserve exit 4.
	}
	if rerr := renderer.Render(cmd.OutOrStdout(), resp); rerr != nil {
		return fmt.Errorf("write output: %w", rerr)
	}
	if opts.FailOnNew && resp.HasRegressions() {
		return ui.ErrViolationsFound
	}
	return nil
}
