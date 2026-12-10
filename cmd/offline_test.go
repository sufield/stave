package cmd

import (
	"strings"
	"testing"
)

// TestOfflineHelpSuffix_ProdCommands verifies that every production command
// that should display the offline guarantee does so, preventing drift.
func TestOfflineHelpSuffix_ProdCommands(t *testing.T) {
	root := getRootCmd()

	// Command paths that must contain the offline help text in the prod binary.
	required := [][]string{
		{"apply"},
		{"ci"},
		{"ci", "baseline"},
		{"ci", "gate"},
		{"ci", "fix-loop"},
		{"snapshot"},
		{"snapshot", "diff"},
		{"snapshot", "upcoming"},
		{"snapshot", "archive"},
		{"snapshot", "quality"},
		{"snapshot", "status"},
		{"snapshot", "risk"},
		{"explain"},
		{"lint"},
		{"diagnose"},
		{"check"},
	}

	for _, path := range required {
		cmd, _, err := root.Find(path)
		if err != nil {
			t.Errorf("command path %v not found: %v", path, err)
			continue
		}
		long := cmd.Long
		if !strings.Contains(long, "Offline-only") {
			t.Errorf("%v: Long help does not contain 'Offline-only'", path)
		}
	}
}
