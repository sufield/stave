package cmd

import (
	"errors"
	"fmt"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/sufield/stave/cmd/cmdutil"
	"github.com/sufield/stave/cmd/cmdutil/cliflags"
	"github.com/sufield/stave/internal/cli/ui"
	"github.com/sufield/stave/internal/core/contracts"
	"github.com/sufield/stave/internal/platform/logging"
)

// AddGlobalFlags wires persistent global flags onto the provided root command.
func AddGlobalFlags(root *cobra.Command, flags *globalFlagsType) {
	root.SetFlagErrorFunc(func(cmd *cobra.Command, err error) error {
		if gone := goneFlagError(err); gone != nil {
			return gone
		}
		if invalid, ok := errors.AsType[*pflag.InvalidValueError](err); ok {
			name := "--" + invalid.GetFlag().Name
			fix := fmt.Sprintf("Pass a value that %s takes: `%s --help` says which.", name, cmd.CommandPath())
			if invalid.GetFlag().Value.Type() == "bool" {
				fix = fmt.Sprintf("Write %s or %s=false.", name, name)
			}
			return contracts.NewFixableError(err, fix, "")
		}
		return &ui.UserError{Err: ui.SuggestFlagParseError(err, cliflags.CollectVisibleFlags(cmd))}
	})

	p := root.PersistentFlags()

	// Output. cliflags.ApplyEnv reads the variables of these flags.
	p.BoolVar(&flags.Quiet, cliflags.FlagQuiet, false, "Hide the result, in every format; errors and warnings stay (not for version and completion)")
	p.BoolVar(&flags.NoColor, "no-color", false, "Disable ANSI colors in output")

	// Logging
	p.CountVarP(&flags.Verbosity, "verbose", "v", "Increase verbosity (-v=INFO, -vv=DEBUG)")
	p.Var(&flags.LogLevel, "log-level", "Log level: debug|info|warn|error (overrides -v)")
	// Seed the LogFormat default by writing the typed field BEFORE
	// p.Var binds it. pflag captures DefValue at registration via
	// Value.String(), so an initial value present at that moment
	// becomes the default cleanly, with Changed=false set by pflag
	// itself. The earlier shape registered first and then called
	// Value.Set("text"), which seeded the value but flipped
	// Changed=true; the previous workaround patched DefValue/Changed
	// back via direct field mutation, a known smell that depended on
	// pflag's internals. Initialising the field before binding takes
	// the clean public-API path.
	flags.LogFormat = logging.FormatText
	p.Var(&flags.LogFormat, "log-format", "Log format: text|json")
	p.StringVar(&flags.LogFile, cliflags.FlagLogFile, "", "Write logs to file instead of stderr")
	p.BoolVar(&flags.LogTimestamps, "log-timestamps", false, "Include timestamps in logs (breaks determinism)")

	// Safety
	p.BoolVar(&flags.Sanitize, cliflags.FlagSanitize, false, "Sanitize infrastructure identifiers (bucket names, ARNs, policies) from output")
	p.Var(&flags.PathMode, cliflags.FlagPathMode, "Paths in the report: base (last part only, the default) or full (for apply, diff and ci baseline check)")
	p.BoolVar(&flags.AllowSymlinkOut, cliflags.FlagSymlink, false, "Allow writing files through symlinks; without it, that is an error")

	// Developer (hidden). MarkHidden returns an error only when the
	// named flag does not exist on the FlagSet — a programming-time
	// invariant under our control, not a runtime condition. The
	// blank-identifier discards papered over a bug where a typo in
	// the flag name silently failed to hide the flag from --help;
	// mustHide panics with the offending name so the developer sees
	// the typo at startup.
	p.StringVar(&flags.CPUProfile, "cpu-profile", "", "Write CPU profile to file")
	p.StringVar(&flags.MemProfile, "mem-profile", "", "Write heap profile to file")
	mustHide(p, "cpu-profile")
	mustHide(p, "mem-profile")
}

func mustHide(fs *pflag.FlagSet, name string) {
	if err := fs.MarkHidden(name); err != nil {
		panic(fmt.Sprintf("cmd.mustHide: flag %q: %v", name, err))
	}
}

// refusedGlobalFlags returns the global flags that the command can't use. Typing
// one is an error; its variable is for all commands, so there it is not read.
func refusedGlobalFlags(cmd *cobra.Command) []string {
	switch cmd.CommandPath() {
	case "stave apply", "stave diff", "stave ci baseline check":
		return nil
	case "stave version", "stave completion", "stave gen-man": // the result is all they have
		return []string{cliflags.FlagPathMode, cliflags.FlagQuiet}
	}
	return []string{cliflags.FlagPathMode}
}

// checkGlobalFlags refuses the global flags that have no effect in this run.
func checkGlobalFlags(cmd *cobra.Command) error {
	if err := cliflags.RejectFlags(cmd, "`"+cmd.CommandPath()+"`", refusedGlobalFlags(cmd)...); err != nil {
		return err //nolint:wrapcheck // names the flag (exit 2).
	}
	writesFile := cmd.Flags().Changed("cpu-profile") || cmd.Flags().Changed("mem-profile") || cmd.Flags().Changed(cliflags.FlagLogFile)
	if writesFile || cmd.Annotations[cmdutil.AnnotationWritesFile] == "true" {
		return nil
	}
	return cliflags.RequireWith(cmd, cliflags.FlagLogFile, cliflags.FlagSymlink) //nolint:wrapcheck // names both flags (exit 2).
}

// goneFlagError explains a flag that Stave no longer has. It returns nil
// for any other parse error.
func goneFlagError(err error) error {
	var unknown *pflag.NotExistError
	if !errors.As(err, &unknown) {
		return nil
	}
	name := unknown.GetSpecifiedName()
	if len(name) == 1 {
		return goneFlag("-" + name)
	}
	return goneFlag("--" + name)
}

// goneFlagBeforeCommand is the same for a flag typed before the command. Cobra
// takes the word after an unknown flag as its value, so `stave --force ci
// baseline save` fails on the word "baseline" and never names the flag.
func goneFlagBeforeCommand(args []string) error {
	for _, arg := range args {
		if !strings.HasPrefix(arg, "-") {
			return nil
		}
		name, _, _ := strings.Cut(arg, "=")
		if err := goneFlag(name); err != nil {
			return err
		}
	}
	return nil
}

func goneFlag(name string) error {
	gone := &contracts.FixableError{
		Err:    fmt.Errorf("%s was removed, because it did nothing", name),
		Fix:    "Delete it from the command.",
		Reason: "The result is the same without it.",
	}
	switch name {
	case "--yes", "-y", "--log-timings":
	case "--freshness-threshold", "--skip-freshness":
		gone.Fix += " To stop on old snapshots, use `stave apply --assert-recent 24h`."
	case "--strict":
		gone.Err = errors.New("--strict is no longer a global flag")
		gone.Fix = "Put it after the command: `stave apply --strict` or `stave lint --strict`."
		gone.Reason = "Only these two commands use it."
	case "--force":
		gone.Err = errors.New("--force is no longer a global flag")
		gone.Fix = "Remove it, or put it after the command that uses it: `stave ci baseline save --force`."
		gone.Reason = "No other command overwrites a file."
	default:
		return nil
	}
	return gone
}
