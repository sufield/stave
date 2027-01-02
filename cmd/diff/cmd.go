// Package diff implements `stave diff`, which compares a before and an
// after: two observation directories (evaluated with the same controls),
// or two evaluation JSON files. Both report resolved and new findings.
// With --drift it compares raw snapshots for asset changes instead.
package diff

import (
	"errors"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/sufield/stave/cmd/cmdutil"
	"github.com/sufield/stave/cmd/cmdutil/cliflags"
	ciops "github.com/sufield/stave/internal/cli/ops/ci"
	diffops "github.com/sufield/stave/internal/cli/ops/diff"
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
                                introducing new findings. A finding is
                                remediated only when the newest snapshot of
                                the asset's collector shows the asset and the
                                control passes. If the asset is missing
                                there, it is in not_seen; if a field is
                                missing, it is in undecided. Compound chains are listed the
                                same way: closed_chains, open_chains,
                                new_chains, not_seen_chains and
                                undecided_chains.
  Two evaluation JSON files     Compares the findings of two
                                ` + "`stave apply --format json`" + ` outputs, for
                                example main against a pull request. Make
                                both with ` + "`stave apply --include-atomic`" + `.
  --drift with two snapshot     Compares the snapshots without evaluating them:
  files, or with none           assets added, removed and modified, with
                                property-level changes. With no arguments it
                                compares the latest two in --observations.

Inputs:
  <before>, <after>   Two observation directories, or two evaluation JSON files

  Observation directories only:
  --controls, -i      Control sources: a control directory or "builtin"
                      (repeatable or comma-separated; default: builtin)
  --exclude-controls  Control IDs to leave out (comma-separated)
  --max-unsafe        Maximum allowed unsafe duration
  --eval-time         Evaluation reference timestamp (RFC3339) for deterministic output

  Evaluation files only:
  --format, -f        Output format: json or text (default: json)
  --fail-on-new       Exit 3 for new findings and 5 when safety is not proven;
                      false only reports and exits 0 (default: true)

  --drift only:
  --observations, -o  Snapshot directory, when no files are given (default: observations)
  --change-type       Filter: PROVISIONED, DECOMMISSIONED, RECONFIGURED (repeatable)
  --asset-type        Filter by asset type (repeatable)
  --asset-id          Filter by asset ID substring
  --format, -f        Output format: text or json (default: text)
  --no-pager          Never page output

Outputs:
  stdout              The comparison report
  stderr              Error messages (if any)

Exit Codes:
  0   - Directories: everything was seen and is fixed. Files: no new findings, and safety is proven (or --fail-on-new=false). --drift: report written
  2   - Input error
  3   - Directories: findings or chains remain, or new ones appeared. Files: new findings (with --fail-on-new)
  4   - Internal error
  5   - Neither, but some are not seen or undecided. Files: also when the new evaluation has
        indeterminate results (with --fail-on-new)
  130 - Interrupted (SIGINT)` + metadata.OfflineHelpSuffix,
		Example: `  # Did the fix work? Compare observations before and after remediation
  stave diff ./obs-before ./obs-after --controls ./controls \
    --eval-time 2026-01-15T00:00:00Z

  # Fail a pull request only on new findings
  stave diff main-evaluation.json pr-evaluation.json
  stave diff main-evaluation.json pr-evaluation.json --format text

  # What changed between the latest two snapshots? (no evaluation)
  stave diff --drift --observations ./observations

  # Compare two snapshot files
  stave diff --drift snap-march.json snap-april.json --format json`,
		Args: cobra.RangeArgs(0, 2),
		PreRunE: func(cmd *cobra.Command, args []string) error {
			if opts.Drift {
				return opts.resolveDrift(cmd, args)
			}
			if len(args) != 2 {
				return ui.FixableError(fmt.Errorf("diff needs <before> and <after>; got %d argument(s)", len(args)),
					"Give two folders of snapshots, or two reports of `stave apply --format json --include-atomic`.")
			}
			if err := cliflags.RequireWith(cmd, "drift", driftOnly...); err != nil {
				return err //nolint:wrapcheck // names both flags (exit 2).
			}
			opts.Before, opts.After = args[0], args[1]
			opts.normalize()
			if err := opts.resolveMode(cmd); err != nil {
				return err
			}
			return opts.validate()
		},
		RunE: func(cmd *cobra.Command, _ []string) error {
			switch opts.mode {
			case modeEvaluations:
				return runEvaluations(cmd, opts)
			case modeDriftLatest, modeDriftFiles:
				return runDrift(cmd, opts)
			}
			return runObservations(cmd, rt, opts)
		},
		Annotations:   map[string]string{cmdutil.AnnotationSanitizeAware: "true"},
		SilenceUsage:  true,
		SilenceErrors: true,
	}

	opts.BindFlags(cmd)
	cliflags.MustComplete(cmd, "change-type", diffops.ObservationDriftChangeTypes()...)
	cliflags.MustComplete(cmd, "format", cliflags.FormatsTextJSON...)
	return cmd
}

func runObservations(cmd *cobra.Command, rt *ui.Runtime, opts *options) error {
	gf := cliflags.GetGlobalFlags(cmd)

	out, outcome, err := diffops.VerifyRemediation(cmd.Context(), diffops.VerifyConfig{
		BeforeDir:   opts.Before,
		AfterDir:    opts.After,
		Controls:    opts.spec,
		MaxUnsafe:   opts.MaxUnsafeDuration,
		EvalTime:    opts.EvalTime,
		SanitizeIDs: gf.Sanitize,
		PathMode:    string(gf.PathMode),
		Progress:    rt.BeginProgress,
	})
	if err != nil {
		return err //nolint:wrapcheck // says what failed and has its exit code.
	}

	if _, werr := cmd.OutOrStdout().Write(out); werr != nil {
		return fmt.Errorf("write verification report: %w", werr)
	}
	switch outcome {
	case diffops.VerifyViolations:
		return ui.ErrViolationsFound
	case diffops.VerifyUnproven:
		return ui.ErrIndeterminateOnly
	}
	return nil
}

func runEvaluations(cmd *cobra.Command, opts *options) error {
	renderer, rerr := NewRenderer(opts.Format)
	if rerr != nil {
		return &ui.UserError{Err: rerr}
	}
	resp, err := diffops.CIDiffResult(cmd.Context(), opts.After, opts.Before, opts.FailOnNew, cliflags.GetGlobalFlags(cmd).GetSanitizer())
	if err != nil {
		if errors.Is(err, stave.ErrInvalidInput) {
			return &ui.UserError{Err: err}
		}
		return err //nolint:wrapcheck // says what failed and has its exit code.
	}
	if rerr := renderer.Render(cmd.OutOrStdout(), resp); rerr != nil {
		return fmt.Errorf("write output: %w", rerr)
	}
	if !opts.FailOnNew {
		return nil
	}
	verdict, err := ciops.ComparisonVerdict(cmd.Context(), opts.After, resp.HasRegressions(), len(resp.NotSeenFindings), len(resp.UndecidedFindings))
	if err != nil {
		return err //nolint:wrapcheck // says what failed and has its exit code.
	}
	return cmdutil.PrintUnproven(cmd.ErrOrStderr(), verdict) //nolint:wrapcheck // exit-code sentinel.
}

// runDrift compares snapshots without evaluating them: the latest two in
// --observations, or two snapshot files.
func runDrift(cmd *cobra.Command, opts *options) error {
	gf := cliflags.GetGlobalFlags(cmd)
	out := cmd.OutOrStdout()
	var rendered []byte
	var err error
	if opts.mode == modeDriftFiles {
		format := opts.Format
		if format == "text" {
			format = "table" // the files comparison's text form
		}
		rendered, err = diffops.DiffSnapshotBundles(opts.Before, opts.After, format, gf.GetSanitizer())
	} else {
		progress := ui.NewRuntime(out, cmd.ErrOrStderr())
		progress.Quiet = gf.Quiet
		stop := progress.BeginProgress("Computing observation delta")
		rendered, err = diffops.DiffObservationDrift(cmd.Context(), diffops.ObservationDriftConfig{
			ObservationsDir: opts.ObservationsDir,
			Format:          opts.Format,
			ChangeTypes:     opts.ChangeTypes,
			AssetTypes:      opts.AssetTypes,
			AssetID:         opts.AssetID,
			SanitizeIDs:     gf.Sanitize,
			PathMode:        string(gf.PathMode),
		})
		stop()
	}
	if err != nil {
		if errors.Is(err, stave.ErrInvalidInput) {
			return &ui.UserError{Err: err}
		}
		return err //nolint:wrapcheck // says what failed and has its exit code.
	}
	pw, closePager := cmdutil.NewPager(cmd.Context(), out, !opts.NoPager && opts.Format != "json")
	_, werr := pw.Write(rendered)
	if cerr := closePager(); cerr != nil && werr == nil {
		werr = cerr
	}
	if werr != nil {
		return fmt.Errorf("write drift report: %w", werr)
	}
	return nil
}
