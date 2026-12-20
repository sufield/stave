package cmd

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/spf13/cobra"

	"github.com/sufield/stave/cmd/apply"
	applylint "github.com/sufield/stave/cmd/apply/lint"
	stavebisect "github.com/sufield/stave/cmd/bisect"
	"github.com/sufield/stave/cmd/cmdutil/compose"
	"github.com/sufield/stave/cmd/diagnose"
	diagreport "github.com/sufield/stave/cmd/diagnose/report"
	stavediff "github.com/sufield/stave/cmd/diff"
	"github.com/sufield/stave/cmd/enforce"
	staveexempt "github.com/sufield/stave/cmd/exempt"
	stavefingerprint "github.com/sufield/stave/cmd/fingerprint"
	stavepack "github.com/sufield/stave/cmd/pack"
	staveplan "github.com/sufield/stave/cmd/plan"
	stavereadiness "github.com/sufield/stave/cmd/readiness"
	search "github.com/sufield/stave/cmd/search"
	staveservices "github.com/sufield/stave/cmd/services"
	stavesnapshotdiff "github.com/sufield/stave/cmd/snapshotdiff"
	artifact "github.com/sufield/stave/internal/adapters/artifacts"
	infrareport "github.com/sufield/stave/internal/adapters/report"
	"github.com/sufield/stave/internal/cli/ui"
	"github.com/sufield/stave/internal/core/report"
	"github.com/sufield/stave/internal/core/reporting"
	"github.com/sufield/stave/internal/platform/fsutil"
)

const (
	groupEvaluate = "evaluate"
	groupData     = "data"
	groupControls = "controls"
	groupAnalysis = "analysis"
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

	// Getting started

	// Control Engine
	root.AddCommand(applylint.NewCmd(ui.DefaultRuntime()))
	root.AddCommand(apply.NewApplyCmd())
	root.AddCommand(stavediff.NewCmd(ui.DefaultRuntime()))
	diagnoseCmd := diagnose.NewDiagnoseCmd(f.NewObsRepo, f.NewCtlRepo)
	diagnoseCmd.AddCommand(diagnose.NewTraceCmd(f.NewCtlRepo, f.NewSnapshotRepo))
	diagnoseCmd.AddCommand(diagnose.NewExplainNarrativeCmd())
	// diagreport (cmd/diagnose/report) renders an evaluation JSON
	// document as text/JSON. It lives under `diagnose` because that
	// is where its source package lives and because two different
	// commands previously declared Use:"report" at the root —
	// the executive posture report (now `stave-grc report`) and
	// this one. Cobra last-write-wins resolved the collision in favour
	// of the executive command, leaving the diagnostic renderer
	// unreachable. Wiring it as a subcommand of `diagnose` matches the
	// package path and resolves the collision.
	reportLoader, rlErr := infrareport.NewEvaluationLoader(func(ctx context.Context, path string) (*report.Assessment, error) {
		return artifact.NewLoader().Evaluation(ctx, fsutil.CleanUserPath(path))
	})
	if rlErr != nil {
		return fmt.Errorf("wire report loader: %w", rlErr)
	}
	diagnoseCmd.AddCommand(diagreport.NewReportCmd(diagreport.Deps{
		UseCaseDeps: reporting.ReportDeps{Loader: reportLoader},
	}))
	root.AddCommand(diagnoseCmd)
	root.AddCommand(diagnose.NewExplainCmd(diagnose.BuiltinWhenNoDir(f.NewCtlRepo)))

	// Workflow & CI

	snapshotCmd := &cobra.Command{
		Use:   "snapshot",
		Short: "Snapshot inspection commands",
		Long:  "Grouped snapshot commands: diff, compare." + OfflineHelpSuffix,
		Args:  cobra.NoArgs,
	}
	root.AddCommand(snapshotCmd)
	wireSnapshotSubtree(snapshotCmd)

	ciCmd := &cobra.Command{
		Use:   "ci",
		Short: "CI/CD policy and baseline commands",
		Long:  "Grouped CI/CD commands: baseline, gate." + OfflineHelpSuffix,
		Args:  cobra.NoArgs,
	}
	root.AddCommand(ciCmd)
	wireCISubtree(ciCmd)

	// Policy fingerprint diagnostics
	root.AddCommand(stavefingerprint.NewCmd())

	// Packs and plan
	root.AddCommand(stavepack.NewCmd())
	root.AddCommand(staveplan.NewCmd())

	// Security chronology
	root.AddCommand(stavebisect.NewCmd())

	// Risk acceptance management
	root.AddCommand(staveexempt.NewCmd())

	// Pre-evaluation readiness assessment (catalog coverage
	// vs observation surface — distinct from `apply --dry-run`,
	// which is schema-validity only). Migrated to the pkg/stave
	// facade in Step 2; takes no Deps (loading is the library's
	// responsibility — see docs/architecture/pkg-stave-facade.md).
	root.AddCommand(stavereadiness.NewCmd())

	// Service registry — tracks the AWS service universe and
	// Stave's coverage. Hidden; internal development tooling.
	root.AddCommand(staveservices.NewCmd())

	// Free-form search across controls + chains + asset types.
	// Bridges user intent ("public S3 bucket") to catalog vocabulary
	// without forcing the user to know the taxonomy first.
	root.AddCommand(search.NewCmd())

	root.AddCommand(newCapabilitiesCmd())
	root.AddCommand(newCompletionCmd())
	root.AddCommand(newVersionCmd(app.Edition))

	return nil
}

func wireSnapshotSubtree(snapshotCmd *cobra.Command) {
	snapshotCmd.AddCommand(enforce.NewDiffCmd())

	snapshotCompareCmd := stavesnapshotdiff.NewCmd()
	snapshotCompareCmd.Use = "compare"
	snapshotCompareCmd.Short = "Compare two explicit snapshot files"
	snapshotCmd.AddCommand(snapshotCompareCmd)
}

func wireCISubtree(ciCmd *cobra.Command) {
	ciCmd.AddCommand(enforce.NewBaselineCmd())
	// Gate adapters (FindingsCounter, BaselineComparer, OverdueCounter)
	// are wired internally by pkg/stave.Gate.
	ciCmd.AddCommand(enforce.NewGateCmd())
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
