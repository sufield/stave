package cmd

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/sufield/stave/cmd/cmdutil"
	"github.com/sufield/stave/internal/core/contracts"
)

// wrapArgsValidators makes every positional-argument error a user error
// (exit 2) that names the fix. Cobra's validators return plain errors
// such as "accepts 1 arg(s), received 0", which would otherwise be
// reported as an internal error with a generic hint.
//
// Cobra never calls the validator of a command that only groups others: it
// prints the help and ends with 0, whatever words follow. Such a command gets a
// RunE that prints the help, so that an unknown word is an error.
func wrapArgsValidators(cmd *cobra.Command) {
	if !cmd.Runnable() && cmd.HasSubCommands() && cmd.HasParent() {
		cmd.RunE = func(c *cobra.Command, _ []string) error { return c.Help() }
		cmd.Annotations = map[string]string{cmdutil.AnnotationGroup: "true", cmdutil.AnnotationSanitizeAware: "true"}
		cmd.SilenceUsage, cmd.SilenceErrors, cmd.DisableFlagsInUseLine = true, true, true
	}
	if validate := cmd.Args; validate != nil {
		cmd.Args = func(c *cobra.Command, args []string) error {
			err := validate(c, args)
			if err == nil {
				return nil
			}
			if c.Annotations[cmdutil.AnnotationGroup] != "" {
				return contracts.NewFixableError(err,
					fmt.Sprintf("Use one of its commands. `%s --help` lists them.", c.CommandPath()),
					fmt.Sprintf("`%s` only groups other commands.", c.CommandPath()))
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
