package cmd

import "testing"

func TestPromotedCommandsRegistered(t *testing.T) {
	t.Parallel()
	app, err := NewApp()
	if err != nil {
		t.Fatalf("NewApp: %v", err)
	}
	root := app.Root

	promoted := []string{
		"version",
		"lint",
	}

	for _, use := range promoted {
		cmd, _, err := root.Find([]string{use})
		if err != nil || cmd == nil {
			t.Fatalf("expected command %q to be registered in production tree", use)
		}
	}

	subcommands := map[string][]string{
		"diagnose": {"finding", "trace", "control", "bisect", "fingerprint"},
	}
	for parent, subs := range subcommands {
		for _, sub := range subs {
			cmd, _, err := root.Find([]string{parent, sub})
			if err != nil || cmd == nil {
				t.Fatalf("expected command %q to be registered under %s", sub, parent)
			}
		}
	}
}
