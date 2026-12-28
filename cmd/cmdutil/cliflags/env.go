package cliflags

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/sufield/stave/internal/cli/ui"
	"github.com/sufield/stave/internal/core/kernel"
	"github.com/sufield/stave/internal/env"
	"github.com/sufield/stave/internal/util/suggest"
)

// fromEnv marks a flag whose value came from a variable. Changed stays false:
// it means "on the command line", and only that makes a flag conflict with
// another one.
const fromEnv = "stave:from-env"

// ApplyEnv sets each flag of cmd that is not on the command line from the
// variable that stands for it in env.All. It is the only place that does, so
// every command that has the flag follows the same order: flag, variable,
// default. A bad value is an input error that names the variable. It skips the
// flags in unused, which have no effect in cmd.
func ApplyEnv(cmd *cobra.Command, unused ...string) error {
	for _, e := range env.All() {
		f := flagOf(cmd, e)
		if f == nil || f.Changed || e.Raw() == "" || slices.Contains(unused, f.Name) {
			continue
		}
		if err := setFromEnv(cmd, f, e); err != nil {
			return &ui.UserError{Err: fmt.Errorf("invalid %s %q: %w", e.Name, e.Raw(), err)}
		}
	}
	return nil
}

func setFromEnv(cmd *cobra.Command, f *pflag.Flag, e env.Entry) error {
	value := e.Raw()
	switch {
	case f.Name == "eval-time":
		if _, err := time.Parse(time.RFC3339, value); err != nil {
			return errors.New("use RFC3339: 2026-01-15T00:00:00Z")
		}
	case f.Name == "max-unsafe":
		if _, err := kernel.ParseDuration(value); err != nil {
			return errors.New("use a format like 168h, 7d or 1d12h")
		}
	case f.Value.Type() == "bool":
		b, err := env.ParseBool(value)
		if err != nil {
			return errors.New("use true or false")
		}
		value = strconv.FormatBool(b)
	}
	if complete, ok := cmd.GetFlagCompletionFunc(f.Name); ok { // the flag takes fixed values
		value = strings.ToLower(value)
		if allowed, _ := complete(cmd, nil, ""); !slices.Contains(allowed, value) {
			return fmt.Errorf("%s accepts %s", cmd.CommandPath(), strings.Join(allowed, ", "))
		}
	}
	if err := f.Value.Set(value); err != nil {
		return err //nolint:wrapcheck // the caller names the variable.
	}
	if f.Annotations == nil {
		f.Annotations = map[string][]string{}
	}
	f.Annotations[fromEnv] = []string{e.Name}
	return nil
}

func flagOf(cmd *cobra.Command, e env.Entry) *pflag.Flag {
	if e.Flag == "" {
		return nil
	}
	return cmd.Flags().Lookup(e.Flag)
}

// EnvDefault returns the built-in default of a flag that a variable stands for.
func EnvDefault(flag string) string {
	i := slices.IndexFunc(env.All(), func(e env.Entry) bool { return e.Flag == flag })
	return env.All()[i].DefaultValue
}

// Source says where the value of a flag comes from: the name of the variable,
// or the flag. Error messages use it, so the user looks in the right place.
func Source(cmd *cobra.Command, flag string) string {
	if f := cmd.Flags().Lookup(flag); f != nil && len(f.Annotations[fromEnv]) == 1 {
		return f.Annotations[fromEnv][0]
	}
	return "--" + flag
}

// IsSet reports whether the flag has a value from the command line or from its
// variable, and not its default.
func IsSet(cmd *cobra.Command, flag string) bool {
	return cmd.Flags().Changed(flag) || Source(cmd, flag) != "--"+flag
}

// MisspelledEnv returns a warning for each STAVE_ variable that looks like a
// misspelling of one that stands for a flag. Other unknown names are fine:
// scripts use their own.
func MisspelledEnv(environ []string) []string {
	const prefix = "STAVE_"
	known := map[string]bool{}
	for _, e := range env.All() {
		known[e.Name] = true
	}
	var warnings []string
	for _, kv := range environ {
		name, _, _ := strings.Cut(kv, "=")
		suffix, ok := strings.CutPrefix(name, prefix)
		if !ok || known[name] || len(suffix) < 5 { // a short name is close to too many
			continue
		}
		for _, e := range env.All() {
			if e.Flag != "" && suggest.Distance(suffix, strings.TrimPrefix(e.Name, prefix)) <= 2 {
				warnings = append(warnings, fmt.Sprintf("Warning: Stave doesn't read %s. Did you mean %s?", name, e.Name))
				break
			}
		}
	}
	slices.Sort(warnings)
	return warnings
}

// AddEnvHelp names the variable in the help of every flag that has one.
func AddEnvHelp(cmd *cobra.Command) {
	name := func(f *pflag.Flag) {
		i := slices.IndexFunc(env.All(), func(e env.Entry) bool { return e.Flag == f.Name })
		if i >= 0 {
			f.Usage += " (env: " + env.All()[i].Name + ")"
		}
	}
	cmd.LocalNonPersistentFlags().VisitAll(name)
	cmd.PersistentFlags().VisitAll(name)
	for _, sub := range cmd.Commands() {
		AddEnvHelp(sub)
	}
}
