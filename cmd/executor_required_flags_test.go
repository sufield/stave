package cmd

import (
	"errors"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/sufield/stave/cmd/cmdutil/cliflags"
	"github.com/sufield/stave/internal/cli/ui"
)

func requiredFlagsCmd() *cobra.Command {
	c := &cobra.Command{Use: "asff", RunE: func(*cobra.Command, []string) error { return nil }}
	c.Flags().String("assessment", "", "stave apply JSON output (required)")
	c.Flags().String("out", "", "Write the `file` here")
	cliflags.MustMarkRequired(c, "assessment")
	cliflags.MustMarkRequired(c, "out")
	return c
}

func TestRequiredFlagsError_IsInputErrorNamingEachFlag(t *testing.T) {
	c := requiredFlagsCmd()
	c.SetArgs(nil)
	c.SilenceErrors, c.SilenceUsage = true, true
	execErr := c.Execute()
	if execErr == nil {
		t.Fatal("cobra accepted missing required flags")
	}
	err := requiredFlagsError(c, execErr)
	if got := ExitCode(err); got != ui.ExitInputError {
		t.Fatalf("exit = %d, want %d", got, ui.ExitInputError)
	}
	fix, reason, ok := ui.FixFor(err)
	if !ok {
		t.Fatalf("error carries no fix: %v", err)
	}
	for _, want := range []string{"--assessment <value> (stave apply JSON output)", "--out <file> (Write the file here)"} {
		if !strings.Contains(fix, want) {
			t.Errorf("fix %q lacks %q", fix, want)
		}
	}
	if !strings.Contains(reason, "--assessment or --out") || !strings.Contains(reason, "without them") {
		t.Errorf("reason %q must name both flags", reason)
	}
	info := resolvePrimaryErrorSignal(err, err.Error(), "", "")
	if info.Code != ui.CodeInvalidInput {
		t.Errorf("code = %s, want %s", info.Code, ui.CodeInvalidInput)
	}
}

func TestRequiredFlagsError_LeavesOtherErrorsAlone(t *testing.T) {
	other := errors.New("boom")
	if got := requiredFlagsError(requiredFlagsCmd(), other); got != other {
		t.Fatalf("unrelated error rewritten: %v", got)
	}
	missing := errors.New(`required flag(s) "assessment" not set`)
	if got := requiredFlagsError(nil, missing); got != missing {
		t.Fatalf("nil command must leave the error unchanged: %v", got)
	}
}
