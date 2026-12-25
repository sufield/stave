package gate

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
  - fail_on_overdue_upcoming

Inputs:
  --policy          CI failure policy mode (default: STAVE_CI_FAILURE_POLICY, else fail_on_any_violation)
  --in              Path to evaluation JSON, or - for stdin (required for fail_on_any/new)
  --baseline        Path to baseline JSON (required for fail_on_new_violation)
  --controls, -i    Control sources for fail_on_overdue_upcoming: a control
                    directory or "builtin" (repeatable or comma-separated; default: builtin)
  --exclude-controls  Control IDs to leave out (comma-separated)
  --observations, -o Path to observation snapshots directory (used by fail_on_overdue_upcoming)
  --max-unsafe      Maximum allowed unsafe duration (used by fail_on_overdue_upcoming)
  --eval-time             Reference time (RFC3339). If omitted, uses wall clock
  --format, -f      Output format: text or json (default: text)

Outputs:
  stdout            Gate result summary (text or JSON)
  stderr            Error messages (if any)

Exit Codes:
  0   - Policy passed; no violations detected
  2   - Invalid input or configuration error
  3   - Policy failed; violations detected
  4   - Internal error
  5   - No violations, but indeterminate results (data missing): not a pass
  130 - Interrupted (SIGINT)` + metadata.OfflineHelpSuffix,
		Example: `  # Fail on any findings in evaluation output
  stave ci gate --policy fail_on_any_violation --in output/evaluation.json

  # Gate straight from apply, without a file
  stave apply --format json ... | stave ci gate --policy fail_on_any_violation --in -

  # Fail only on newly introduced findings
  stave ci gate --policy fail_on_new_violation --in output/evaluation.json --baseline output/baseline.json

  # Fail when any upcoming action is already overdue
  stave ci gate --policy fail_on_overdue_upcoming --controls ./controls --observations ./observations`,
		Args: cobra.NoArgs,
		PreRunE: func(cmd *cobra.Command, _ []string) error {
			return opts.Prepare(cmd)
		},
		RunE: func(cmd *cobra.Command, _ []string) error {
			gf := cliflags.GetGlobalFlags(cmd)

			out, warnings, result, err := ciops.RunGateResult(cmd.Context(), ciops.GateRunConfig{
				Policy:          opts.Policy,
				InPath:          opts.InPath,
				Stdin:           cmd.InOrStdin(),
				BaselinePath:    opts.BaselinePath,
				Controls:        opts.spec,
				ObservationsDir: opts.ObservationsDir,
				MaxUnsafe:       opts.MaxUnsafeDuration,
				EvalTime:        opts.EvalTime,
				Format:          opts.Format,
				Quiet:           gf.Quiet,
			})
			if err != nil {
				if errors.Is(err, stave.ErrInvalidInput) {
					return &ui.UserError{Err: err}
				}
				return err //nolint:wrapcheck // facade already wrapped ("run gate"); preserve exit 4.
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
		SilenceUsage:  true,
		SilenceErrors: true,
	}

	opts.BindFlags(cmd)
	registerCompletions(cmd)

	return cmd
}

func registerCompletions(cmd *cobra.Command) {
	_ = cmd.RegisterFlagCompletionFunc("policy", cliflags.CompleteFixed(ciops.EnforcementGatePolicies()...))
	_ = cmd.RegisterFlagCompletionFunc("format", cliflags.CompleteFixed(cliflags.FormatsTextJSON...))
}
