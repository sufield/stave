package cmd

import "testing"

func TestGroupedCommandAliasesExist(t *testing.T) {
	root := GetTestRootCmd()

	paths := [][]string{
		{"diagnose", "finding"},
		{"diagnose", "trace"},
		{"diagnose", "control"},
		{"diagnose", "bisect"},
		{"diagnose", "fingerprint"},
		{"ci"},
		{"ci", "baseline"},
		{"ci", "baseline", "save"},
		{"ci", "baseline", "check"},
		{"ci", "gate"},
	}

	for _, path := range paths {
		if _, _, err := root.Find(path); err != nil {
			t.Fatalf("expected grouped command path %v to exist: %v", path, err)
		}
	}
}

func TestFlatLifecycleAndCICommandsAreNotTopLevel(t *testing.T) {
	root := GetTestRootCmd()

	// Merged or moved commands keep no alias under their old name.
	flatTopLevel := [][]string{
		{"upcoming"},
		{"prune"},
		{"baseline"},
		{"gate"},
		{"snapshot"},
		{"readiness"},
		{"pack"},
		{"explain"},
		{"bisect"},
		{"fingerprint"},
		{"capabilities"},
		{"diag"},
	}
	for _, path := range flatTopLevel {
		if _, _, err := root.Find(path); err == nil {
			t.Fatalf("expected top-level command %q to be removed", path[0])
		}
	}
}
