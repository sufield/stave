package cmd

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/sufield/stave/internal/core/contracts"
)

// cobraRequiredFlags matches Cobra's message for missing required flags:
// required flag(s) "a", "b" not set.
var cobraRequiredFlags = regexp.MustCompile(`^required flag\(s\) (.+) not set$`)

// requiredFlagsError turns Cobra's missing-required-flag error into an
// input error (exit 2) whose fix names each flag and what to pass. Any
// other error is returned unchanged.
func requiredFlagsError(cmd *cobra.Command, err error) error {
	m := cobraRequiredFlags.FindStringSubmatch(err.Error())
	if m == nil || cmd == nil {
		return err
	}
	var names, fixes []string
	for q := range strings.SplitSeq(m[1], ", ") {
		name := strings.Trim(q, `"`)
		names = append(names, "--"+name)
		fixes = append(fixes, flagFix(cmd.Flags().Lookup(name), name))
	}
	fix := "Pass " + strings.Join(fixes, "; and ") + "."
	reason := fmt.Sprintf("`%s` has no default for %s, so it cannot run without %s.",
		cmd.CommandPath(), strings.Join(names, " or "), plural(len(names), "it", "them"))
	return &contracts.FixableError{Err: err, Fix: fix, Reason: reason}
}

// flagFix describes one flag to pass: "--name <value> (usage)".
func flagFix(f *pflag.Flag, name string) string {
	if f == nil {
		return "--" + name
	}
	varname, usage := pflag.UnquoteUsage(f)
	out := "--" + name
	if varname == f.Value.Type() {
		// pflag falls back to the type name ("string"); say "value".
		varname = "value"
	}
	if varname != "" {
		out += " <" + varname + ">"
	}
	usage = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(usage), "(required)"))
	if usage != "" {
		out += " (" + strings.TrimSuffix(usage, ".") + ")"
	}
	return out
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}
