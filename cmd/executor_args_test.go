package cmd

import (
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/sufield/stave/internal/cli/ui"
)

func TestWrapArgsValidators(t *testing.T) {
	root := &cobra.Command{Use: "stave"}
	needsOne := &cobra.Command{Use: "init <template-name>", Args: cobra.ExactArgs(1), RunE: func(*cobra.Command, []string) error { return nil }}
	takesNone := &cobra.Command{Use: "apply", Args: cobra.NoArgs, RunE: func(*cobra.Command, []string) error { return nil }}
	root.AddCommand(needsOne, takesNone)
	wrapArgsValidators(root)

	for _, tc := range []struct {
		cmd     *cobra.Command
		args    []string
		wantFix string
	}{
		{needsOne, nil, "Run it as `stave init <template-name>`"},
		{takesNone, []string{"extra"}, `Remove "extra"`},
	} {
		err := tc.cmd.Args(tc.cmd, tc.args)
		if ui.ExitCode(err) != ui.ExitInputError {
			t.Errorf("%s %v: exit = %d, want %d", tc.cmd.Name(), tc.args, ui.ExitCode(err), ui.ExitInputError)
		}
		fix, reason, ok := ui.FixFor(err)
		if !ok || !strings.Contains(fix, tc.wantFix) || reason == "" {
			t.Errorf("%s %v: fix = %q, reason = %q, want fix containing %q", tc.cmd.Name(), tc.args, fix, reason, tc.wantFix)
		}
	}
	if err := needsOne.Args(needsOne, []string{"x"}); err != nil {
		t.Errorf("valid args rejected: %v", err)
	}
}
