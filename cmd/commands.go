package cmd

import (
	"log/slog"

	"github.com/spf13/cobra"

	"github.com/sufield/stave/cmd/apply"
	applylint "github.com/sufield/stave/cmd/apply/lint"
	stavebisect "github.com/sufield/stave/cmd/bisect"
	"github.com/sufield/stave/cmd/cmdutil/compose"
	"github.com/sufield/stave/cmd/diagnose"
	stavediff "github.com/sufield/stave/cmd/diff"
	"github.com/sufield/stave/cmd/enforce"
	staveexempt "github.com/sufield/stave/cmd/exempt"
	stavefingerprint "github.com/sufield/stave/cmd/fingerprint"
	staveplan "github.com/sufield/stave/cmd/plan"
	"github.com/sufield/stave/internal/cli/ui"
)

const (
	groupEvaluate = "evaluate"
	groupSetup    = "setup"
)

// WireCommands attaches the full command tree to the root command and
// returns any wiring error encountered. Callers (NewApp) propagate to
// the executor, which exits with ExitInternal so the operator sees the
// failure on stderr instead of a panic stack trace.
// This is intentionally the single command registration point for the entire CLI.
// Every command and subcommand is registered here so the full tree is visible
// in one place. Do not split registration across packages — that makes the
// command hierarchy harder to reason about and the registration order non-obvious.
func WireCommands(app *App) error {
	root := app.Root
	f := compose.DefaultFactories()

	root.AddCommand(staveplan.NewCmd())
	root.AddCommand(applylint.NewCmd(ui.DefaultRuntime()))
	root.AddCommand(apply.NewApplyCmd())
	root.AddCommand(stavediff.NewCmd(ui.DefaultRuntime()))

	diagnoseCmd := diagnose.NewDiagnoseCmd(f.NewObsRepo, f.NewCtlRepo)
	diagnoseCmd.AddCommand(diagnose.NewTraceCmd(f.NewCtlRepo, f.NewSnapshotRepo))
	diagnoseCmd.AddCommand(diagnose.NewControlCmd(diagnose.BuiltinWhenNoDir(f.NewCtlRepo)))
	diagnoseCmd.AddCommand(stavebisect.NewCmd())
	diagnoseCmd.AddCommand(stavefingerprint.NewCmd())
	root.AddCommand(diagnoseCmd)

	root.AddCommand(staveexempt.NewCmd())

	ciCmd := &cobra.Command{
		Use:   "ci",
		Short: "CI/CD policy and baseline commands",
		Long:  "Grouped CI/CD commands: baseline, gate." + OfflineHelpSuffix,
		Args:  cobra.NoArgs,
	}
	ciCmd.AddCommand(enforce.NewBaselineCmd())
	// Gate adapters (FindingsCounter, BaselineComparer, OverdueCounter)
	// are wired internally by pkg/stave.Gate.
	ciCmd.AddCommand(enforce.NewGateCmd())
	root.AddCommand(ciCmd)

	root.AddCommand(newCompletionCmd())
	root.AddCommand(newVersionCmd())

	return nil
}

// assignCommandGroup stamps the named subcommand with the given help
// group ID. A subcommand that is not registered in this build (the
// edition-stripped case) is treated as a soft skip: the help groupMap
// names every command that could exist, and a stripped edition
// simply has fewer of them. Soft-skip logging is slog.Debug, not
// slog.Warn, because edition stripping is the normal case for
// release builds — the WARN was firing on every `stave --help`
// invocation and felt like a bug to users.
func assignCommandGroup(root *cobra.Command, use, groupID string) {
	cmd, _, err := root.Find([]string{use})
	if err != nil {
		slog.Debug("assignCommandGroup: subcommand not present in this build; skipping",
			"use", use, "group_id", groupID, "error", err)
		return
	}
	// Cobra's Find returns the root command (no error) when no
	// matching subcommand exists. Stamping GroupID onto the root
	// would corrupt the help layout, so the same soft-skip rule
	// applies.
	if cmd == nil || cmd == root {
		slog.Debug("assignCommandGroup: subcommand not present in this build; skipping",
			"use", use, "group_id", groupID)
		return
	}
	cmd.GroupID = groupID
}
