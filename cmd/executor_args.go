package cmd

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/sufield/stave/internal/core/contracts"
)

// wrapArgsValidators makes every positional-argument error a user error
// (exit 2) that names the fix. Cobra's validators return plain errors
// such as "accepts 1 arg(s), received 0", which would otherwise be
// reported as an internal error with a generic hint.
func wrapArgsValidators(cmd *cobra.Command) {
	if validate := cmd.Args; validate != nil {
		cmd.Args = func(c *cobra.Command, args []string) error {
			err := validate(c, args)
			if err == nil {
				return nil
			}
			if !c.HasAvailableSubCommands() && !strings.ContainsAny(c.Use, "<[") && len(args) > 0 {
				fix := fmt.Sprintf("Remove %q and pass the command's inputs as flags: `%s`. `%s --help` lists them.",
					strings.Join(args, " "), c.UseLine(), c.CommandPath())
				reason := fmt.Sprintf("`%s` takes no positional arguments, so it cannot tell what %q is for.",
					c.CommandPath(), strings.Join(args, " "))
				return contracts.NewFixableError(err, fix, reason)
			}
			fix := fmt.Sprintf("Run it as `%s`. `%s --help` describes each argument.",
				c.UseLine(), c.CommandPath())
			reason := fmt.Sprintf("`%s` reads its input from positional arguments, and the ones given do not match what it expects.",
				c.CommandPath())
			return contracts.NewFixableError(err, fix, reason)
		}
	}
	for _, sub := range cmd.Commands() {
		wrapArgsValidators(sub)
	}
}
