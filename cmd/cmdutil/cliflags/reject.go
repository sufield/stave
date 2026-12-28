package cliflags

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/sufield/stave/internal/core/contracts"
)

// RejectFlags returns an input error when one of names was given on the command
// line. with is what gives them no meaning: another flag, or the kind of input.
// Two flags that never go together belong in a Cobra flag group instead.
func RejectFlags(cmd *cobra.Command, with string, names ...string) error {
	given := givenFlags(cmd, names)
	if given == "" {
		return nil
	}
	return &contracts.FixableError{
		Err:    fmt.Errorf("%s has no effect with %s", given, with),
		Fix:    "Remove " + given + ".",
		Reason: fmt.Sprintf("`%s` would ignore it, and the result would not be the one you asked for.", cmd.CommandPath()),
	}
}

// RequireWith returns an input error when one of names was given on the command
// line without the flag that it belongs to.
func RequireWith(cmd *cobra.Command, needed string, names ...string) error {
	given := givenFlags(cmd, names)
	if given == "" {
		return nil
	}
	return &contracts.FixableError{
		Err:    fmt.Errorf("%s has no effect without --%s", given, needed),
		Fix:    fmt.Sprintf("Add --%s, or remove %s.", needed, given),
		Reason: fmt.Sprintf("`%s` would ignore it, and the result would not be the one you asked for.", cmd.CommandPath()),
	}
}

func givenFlags(cmd *cobra.Command, names []string) string {
	var given []string
	for _, name := range names {
		if cmd.Flags().Changed(name) {
			given = append(given, "--"+name)
		}
	}
	return strings.Join(given, ", ")
}

// CheckValues returns an input error when a flag with fixed values, registered
// by MustComplete, was given another one.
func CheckValues(cmd *cobra.Command) error {
	var err error
	cmd.Flags().Visit(func(f *pflag.Flag) {
		complete, ok := cmd.GetFlagCompletionFunc(f.Name)
		if err != nil || !ok {
			return
		}
		allowed, _ := complete(cmd, nil, "")
		values := []string{f.Value.String()}
		if list, isList := f.Value.(pflag.SliceValue); isList {
			values = list.GetSlice()
		}
		for _, v := range values {
			if !slices.ContainsFunc(allowed, func(a string) bool { return strings.EqualFold(a, strings.TrimSpace(v)) }) {
				err = &contracts.FixableError{
					Err:    fmt.Errorf("invalid --%s %q (use %s)", f.Name, v, strings.Join(allowed, ", ")),
					Fix:    fmt.Sprintf("Pass one of these values to --%s: %s.", f.Name, strings.Join(allowed, ", ")),
					Reason: fmt.Sprintf("`%s` does not know %q.", cmd.CommandPath(), v),
				}
				return
			}
		}
	})
	return err
}

// cobraFlagGroup matches Cobra's message for flags that exclude each other.
var cobraFlagGroup = regexp.MustCompile(`^if any flags in the group \[.+\] are set none of the others can be; \[(.+)\] were all set$`)

// FlagGroupError turns Cobra's message about flags that exclude each other into
// an input error. Any other error is returned unchanged.
func FlagGroupError(err error) error {
	m := cobraFlagGroup.FindStringSubmatch(err.Error())
	if m == nil {
		return err
	}
	flags := "--" + strings.Join(strings.Fields(m[1]), " and --")
	return &contracts.FixableError{
		Err:    fmt.Errorf("%s can't be used together", flags),
		Fix:    "Pass only one of " + flags + ".",
		Reason: "One of them would have no effect.",
	}
}
