package artifacts

import (
	"github.com/spf13/cobra"
	"github.com/sufield/stave/cmd/cmdutil/compose"
	"github.com/sufield/stave/cmd/diagnose"
)

// getTestRootCmd builds a minimal root command with artifact subcommands attached.
func getTestRootCmd() *cobra.Command {
	root := &cobra.Command{
		Use:           "stave",
		SilenceErrors: true,
		SilenceUsage:  true,
	}
	root.PersistentFlags().String("output", "text", "Output format")
	root.PersistentFlags().Bool("quiet", false, "Suppress output")
	root.PersistentFlags().CountP("verbose", "v", "Increase verbosity")
	root.PersistentFlags().Bool("force", false, "Allow overwrite")
	root.PersistentFlags().Bool("sanitize", false, "Sanitize identifiers")
	root.PersistentFlags().String("path-mode", "base", "Path rendering mode")
	root.PersistentFlags().String("log-file", "", "Log file path")

	f := compose.DefaultFactories()
	root.AddCommand(NewControlsCmd(f.NewCtlRepo))
	root.AddCommand(diagnose.NewExplainCmd(BuiltinWhenNoDir(f.NewCtlRepo)))
	root.AddCommand(NewFmtCmd())

	return root
}
