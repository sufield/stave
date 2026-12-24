package cmd

import "testing"

func TestRootHelpGroupsAssigned(t *testing.T) {
	root := getRootCmd()
	if len(root.Groups()) == 0 {
		t.Fatal("expected root command groups to be configured")
	}

	checks := map[string]string{
		"plan":       groupEvaluate,
		"lint":       groupEvaluate,
		"apply":      groupEvaluate,
		"diff":       groupEvaluate,
		"diagnose":   groupEvaluate,
		"exempt":     groupEvaluate,
		"ci":         groupEvaluate,
		"version":    groupSetup,
		"completion": groupSetup,
	}

	for use, wantGroup := range checks {
		cmd, _, err := root.Find([]string{use})
		if err != nil {
			t.Errorf("expected command %q: %v", use, err)
			continue
		}
		if cmd == nil || cmd == root {
			t.Errorf("command %q not found", use)
			continue
		}
		if cmd.GroupID != wantGroup {
			t.Errorf("command %q group=%q, want %q", use, cmd.GroupID, wantGroup)
		}
	}
}

func TestNoUngroupedVisibleCommands(t *testing.T) {
	root := getRootCmd()
	for _, cmd := range root.Commands() {
		if cmd.Hidden || cmd.Name() == "help" {
			continue
		}
		if cmd.GroupID == "" {
			t.Errorf("visible command %q has no help group", cmd.Name())
		}
	}
}
