package baseline

import (
	"errors"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/sufield/stave/cmd/cmdutil"
	"github.com/sufield/stave/cmd/cmdutil/cliflags"
	ciops "github.com/sufield/stave/internal/cli/ops/ci"
	"github.com/sufield/stave/internal/cli/ui"
	"github.com/sufield/stave/internal/platform/metadata"
	"github.com/sufield/stave/pkg/stave"
)

// NewCmd constructs the baseline command tree.
func NewCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "baseline",
		Short: "Manage baseline findings for fail-on-new CI workflows",
		Long: `Baseline helps CI/CD fail only on newly introduced findings.

Use:
  - baseline save: capture current findings as baseline
  - baseline check: compare current findings against a baseline

Example:
  stave apply --controls ./controls --observations ./observations --format json > output/evaluation.json
  stave ci baseline save --in output/evaluation.json --out output/baseline.json
  stave ci baseline check --in output/evaluation.json --baseline output/baseline.json` + metadata.OfflineHelpSuffix,
		Args: cobra.NoArgs,
	}

	cmd.AddCommand(newSaveCmd())
	cmd.AddCommand(newCheckCmd())

	return cmd
}

// --- Save Subcommand ---

func newSaveCmd() *cobra.Command {
	var (
		inPath  string
		outPath = "output/baseline.json"
		force   bool
	)

	cmd := &cobra.Command{
		Use:         "save",
		Annotations: map[string]string{cmdutil.AnnotationWritesFile: "true"},
		Short:       "Save evaluation findings as baseline",
		Long: `Save captures the current evaluation findings as a baseline snapshot.
Subsequent runs of 'baseline check' compare new findings against this
baseline so CI only fails on newly introduced violations.

Inputs:
  --in     Path to evaluation JSON from 'stave apply --format json'
  --out    Output path for the baseline file (default: output/baseline.json)
  --force  Overwrite that file if it exists; a symlink also needs
           --allow-symlink-output

Exit Codes:
  0    Baseline saved successfully
  2    Input error (missing or invalid evaluation file)
  4    Internal error`,
		Example: `  stave ci baseline save --in output/evaluation.json
  stave ci baseline save --in output/evaluation.json --out baselines/2026-03.json`,
		SilenceUsage:  true,
		SilenceErrors: true,
		Args:          cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			out, err := ciops.BaselineSave(cmd.Context(), inPath, outPath, force, cliflags.GetGlobalFlags(cmd).AllowSymlinkOut)
			if err != nil {
				if errors.Is(err, stave.ErrInvalidInput) {
					return &ui.UserError{Err: err}
				}
				return err //nolint:wrapcheck // facade already wrapped ("save baseline"); preserve exit 4.
			}
			if _, werr := cmd.OutOrStdout().Write(out); werr != nil {
				return fmt.Errorf("write output: %w", werr)
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&inPath, "in", "", "Path to evaluation JSON (required)")
	cmd.Flags().StringVar(&outPath, "out", outPath, "Path to baseline output JSON")
	cmd.Flags().BoolVar(&force, "force", false, "Overwrite the file named by --out if it exists")
	cliflags.MustMarkRequired(cmd, "in")

	return cmd
}

// --- Check Subcommand ---

func newCheckCmd() *cobra.Command {
	var (
		inPath         string
		baselinePath   string
		failOnNew      = true
		warnOnResolved bool
	)

	cmd := &cobra.Command{
		Use:   "check",
		Short: "Compare evaluation findings against baseline and detect new findings",
		Long: `Check compares current evaluation findings against a saved baseline.
New findings (not in the baseline) are reported. Use --fail-on-new to
fail the CI pipeline when new violations appear.

A finding is resolved only when its asset was seen and the control passes. If
the asset is missing from the newest snapshot of its collector, the finding is
in not_seen; if a field is missing, it is in undecided. A chain whose controls still
fail is in undecided too, with the reason. Make the evaluation and
the baseline with 'stave apply --include-atomic'.

Use --warn-on-resolved to emit a warning when baseline findings disappear.
Disappearing findings may indicate data loss rather than remediation.

Inputs:
  --in               Path to current evaluation JSON
  --baseline         Path to saved baseline JSON
  --fail-on-new      Exit 3 for new findings and 5 when safety is not proven;
                     false only reports and exits 0 (default: true)
  --warn-on-resolved Warn when baseline findings disappear (default: false)

Exit Codes:
  0    No new findings (or --fail-on-new=false)
  2    Input error (missing or invalid files)
  3    New findings detected (when --fail-on-new is true)
  4    Internal error
  5    No new findings, but some are not seen or undecided, or the evaluation has
       indeterminate results: safety not proven (when --fail-on-new is true)`,
		Example: `  stave ci baseline check --in output/evaluation.json --baseline output/baseline.json
  stave ci baseline check --in output/evaluation.json --baseline output/baseline.json --fail-on-new=false
  stave ci baseline check --in output/evaluation.json --baseline output/baseline.json --warn-on-resolved`,
		Annotations:   map[string]string{cmdutil.AnnotationSanitizeAware: "true"},
		SilenceUsage:  true,
		SilenceErrors: true,
		Args:          cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			out, verdict, err := ciops.BaselineCheck(cmd.Context(), inPath, baselinePath, failOnNew, cliflags.GetGlobalFlags(cmd).GetSanitizer())
			if err != nil {
				if errors.Is(err, stave.ErrInvalidInput) {
					return &ui.UserError{Err: err}
				}
				return err //nolint:wrapcheck // facade already wrapped ("check baseline"/"write output"); preserve exit 4.
			}
			if warnOnResolved {
				ciops.BaselineWarnResolved(cmd.ErrOrStderr(), out)
			}
			if _, werr := cmd.OutOrStdout().Write(out); werr != nil {
				return fmt.Errorf("write output: %w", werr)
			}
			if verdict != nil {
				return cmdutil.PrintUnproven(cmd.ErrOrStderr(), verdict)
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&inPath, "in", "", "Path to evaluation JSON (required)")
	cmd.Flags().StringVar(&baselinePath, "baseline", "", "Path to baseline JSON (required)")
	cmd.Flags().BoolVar(&failOnNew, "fail-on-new", failOnNew, "Return exit code 3 for new findings, and 5 when safety is not proven; false only reports")
	cmd.Flags().BoolVar(&warnOnResolved, "warn-on-resolved", false, "Warn when baseline findings disappear (may indicate data loss)")
	cliflags.MustMarkRequired(cmd, "in")
	cliflags.MustMarkRequired(cmd, "baseline")

	return cmd
}
