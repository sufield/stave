package cmd

import "github.com/spf13/cobra"

// wireHelpGroups assigns every registered subcommand to one of five
// intent-based help groups. assignCommandGroup soft-skips subcommands
// not present in this build (edition-stripped case).
func wireHelpGroups(root *cobra.Command) {
	root.AddGroup(
		&cobra.Group{ID: groupEvaluate, Title: "Evaluate"},
		&cobra.Group{ID: groupData, Title: "Data"},
		&cobra.Group{ID: groupControls, Title: "Controls"},
		&cobra.Group{ID: groupAnalysis, Title: "Analysis"},
		&cobra.Group{ID: groupSetup, Title: "Setup & Config"},
	)

	groupMap := map[string][]string{
		groupEvaluate: {
			"plan", "apply", "lint", "diff",
			"diagnose", "explain", "bisect", "exempt",
		},
		groupData: {
			"snapshot", "readiness",
		},
		groupControls: {
			"pack", "search",
		},
		groupAnalysis: {
			"fingerprint", "iam",
		},
		groupSetup: {
			"version", "capabilities", "ci", "services",
		},
	}
	for groupID, names := range groupMap {
		for _, name := range names {
			assignCommandGroup(root, name, groupID)
		}
	}
	assignCommandGroup(root, "completion", groupSetup)
	root.SetHelpCommandGroupID(groupSetup)
}
