package gate

import (
	"errors"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/sufield/stave/cmd/cmdutil"
	"github.com/sufield/stave/cmd/cmdutil/cliflags"
	ciops "github.com/sufield/stave/internal/cli/ops/ci"
	"github.com/sufield/stave/internal/cli/ui"
	"github.com/sufield/stave/internal/platform/fsutil"
	"github.com/sufield/stave/internal/platform/metadata"
	"github.com/sufield/stave/pkg/stave"
)

// NewCmd constructs the CI gate command.
func NewCmd() *cobra.Command {
	opts := DefaultOptions()

	cmd := &cobra.Command{
		Use:   "gate",
		Short: "Enforce CI failure policy modes from config or flags",
		Long: `Gate applies a CI failure policy and returns exit code 3 when the policy fails.

Supported policies:
  - fail_on_any_violation
  - fail_on_new_violation
  - fail_on_overdue_upcoming: evaluates the observations as stave apply does and
    fails when an asset has been unsafe for longer than its limit. The limit is
    the control's own max_unsafe_duration, else --max-unsafe. Accepted risks
    don't count. A control that missing data left undecided is never overdue,
    but the gate doesn't pass either: it exits 5.

Every policy also shows how many assets no control evaluates. That number
doesn't change the result.

The gate refuses (exit 2) an evaluation that lacks results, made with
  stave apply --indeterminate-only, or
  stave apply --findings-only
It accepts one that ran fewer controls, for example made with
  stave apply --pack hipaa
and says under "Not checked" what didn't run.

Inputs:
  --policy          CI failure policy mode (default: fail_on_any_violation)
  --in              Path to evaluation JSON, or - for stdin (required for fail_on_any/new)
  --baseline        Path to baseline JSON (required for fail_on_new_violation)
  --controls, -i    Control sources for fail_on_overdue_upcoming: a control
                    directory or "builtin" (repeatable or comma-separated; default: builtin)
  --exclude-controls  Control IDs to leave out (comma-separated)
  --observations, -o Path to observation snapshots directory (used by fail_on_overdue_upcoming)
  --max-unsafe      How long an asset may stay unsafe, for controls without their
                    own limit; 0 allows no time (used by fail_on_overdue_upcoming)
  --acknowledgment-file  Acceptance file written by stave exempt
                    (used by fail_on_overdue_upcoming)
  --eval-time             Reference time (RFC3339). If omitted, uses wall clock
  --format, -f      Output format: text or json (default: text)

Outputs:
  stdout            Gate result summary (text or JSON)
  stderr            Error messages (if any)

Cache:
  Off by default. With STAVE_ASSESSMENT_CACHE=1 and --eval-time,
  fail_on_overdue_upcoming saves its report, which contains ARNs, in the same
  cache as stave apply. See "stave apply --help".

Exit Codes:
  0   - Policy passed; no violations detected
  2   - Invalid input or configuration error
  3   - Policy failed; violations detected
  4   - Internal error
  5   - No violations, but not a pass: results are indeterminate (data missing), or the
        asset of a baseline finding is missing from the newest snapshot, or a
        baseline chain is undecided
  130 - Interrupted (SIGINT)` + metadata.OfflineHelpSuffix,
		Example: `  # Fail on any findings in evaluation output
  stave ci gate --policy fail_on_any_violation --in output/evaluation.json

  # Gate straight from apply, without a file
  stave apply --format json ... | stave ci gate --policy fail_on_any_violation --in -

  # Fail only on newly introduced findings
  stave ci gate --policy fail_on_new_violation --in output/evaluation.json --baseline output/baseline.json

  # Fail when an asset has been unsafe for more than a week
  stave ci gate --policy fail_on_overdue_upcoming --max-unsafe 7d --controls ./controls --observations ./observations`,
		Args: cobra.NoArgs,
		PreRunE: func(cmd *cobra.Command, _ []string) error {
			return opts.Prepare(cmd)
		},
		RunE: func(cmd *cobra.Command, _ []string) error {
			out, warnings, result, err := ciops.RunGateResult(cmd.Context(), ciops.GateRunConfig{
				Policy:          opts.Policy,
				InPath:          opts.InPath,
				Stdin:           cmd.InOrStdin(),
				BaselinePath:    opts.BaselinePath,
				Controls:        opts.spec,
				ObservationsDir: opts.ObservationsDir,
				MaxUnsafe:       opts.MaxUnsafeDuration,
				AcceptanceFile:  fsutil.CleanUserPath(opts.AcceptanceFile),
				EvalTime:        opts.EvalTime,
				Format:          opts.Format,
			})
			if err != nil {
				if errors.Is(err, stave.ErrInvalidInput) {
					return &ui.UserError{Err: err}
				}
				return err //nolint:wrapcheck // says what failed and has its exit code.
			}

			cmdutil.WriteWarnings(cmd.ErrOrStderr(), warnings)
			if _, werr := cmd.OutOrStdout().Write(out); werr != nil {
				return fmt.Errorf("write gate output: %w", werr)
			}
			if result.IsIndeterminate() {
				return ui.ErrIndeterminateOnly
			}
			if !result.Passed {
				return ui.ErrViolationsFound
			}
			return nil
		},
		Annotations:   map[string]string{cmdutil.AnnotationSanitizeAware: "true"},
		SilenceUsage:  true,
		SilenceErrors: true,
	}

	opts.BindFlags(cmd)
	registerCompletions(cmd)

	return cmd
}

func registerCompletions(cmd *cobra.Command) {
	cliflags.MustComplete(cmd, "policy", ciops.EnforcementGatePolicies()...)
	cliflags.MustComplete(cmd, "format", cliflags.FormatsTextJSON...)
}
