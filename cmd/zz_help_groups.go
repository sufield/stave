package cmd

import "github.com/spf13/cobra"

// wireHelpGroups assigns every registered subcommand to an intent-based
// help group. assignCommandGroup soft-skips subcommands
// not present in this build (edition-stripped case).
func wireHelpGroups(root *cobra.Command) {
	root.AddGroup(
		&cobra.Group{ID: groupEvaluate, Title: "Evaluate"},
		&cobra.Group{ID: groupSetup, Title: "Setup & Config"},
	)

	groupMap := map[string][]string{
		groupEvaluate: {"plan", "lint", "apply", "diff", "diagnose", "exempt", "ci"},
		groupSetup:    {"version"},
	}
	for groupID, names := range groupMap {
		for _, name := range names {
			assignCommandGroup(root, name, groupID)
		}
	}
	assignCommandGroup(root, "completion", groupSetup)
	root.SetHelpCommandGroupID(groupSetup)
}
