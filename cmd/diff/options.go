package diff

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"
	"github.com/sufield/stave/cmd/cmdutil/cliflags"
	"github.com/sufield/stave/cmd/cmdutil/cmdctx"
	"github.com/sufield/stave/cmd/cmdutil/dircheck"
	"github.com/sufield/stave/internal/cli/ui"
	"github.com/sufield/stave/internal/platform/fsutil"
	"github.com/sufield/stave/pkg/stave"
)

// mode is what the two arguments are, which picks the comparison.
type mode int

const (
	modeObservations mode = iota // two observation directories: evaluate both, compare
	modeEvaluations              // two evaluation JSON files: compare their findings
)

// options represents the raw CLI flag inputs.
type options struct {
	Before            string
	After             string
	ControlsDir       string
	MaxUnsafeDuration string
	EvalTime          string
	FailOnNew         bool
	Format            string
	mode              mode
}

// newOptions initializes options with zero values for config-derived fields.
// Call resolveConfigDefaults after flag parsing to fill in project-config defaults.
func newOptions() *options {
	return &options{
		ControlsDir: "controls",
		FailOnNew:   true,
		Format:      "json",
	}
}

// resolveConfigDefaults fills flag values from project config when the user
// did not set them explicitly on the command line.
func (o *options) resolveConfigDefaults(cmd *cobra.Command) {
	eval := cmdctx.ResolverFromCmd(cmd)
	if !cmd.Flags().Changed("max-unsafe") {
		o.MaxUnsafeDuration = eval.MaxUnsafeDuration()
	}
}

func (o *options) BindFlags(cmd *cobra.Command) {
	f := cmd.Flags()

	f.StringVarP(&o.ControlsDir, "controls", "i", o.ControlsDir, "Path to control definitions directory (observation directories only)")
	f.StringVar(&o.MaxUnsafeDuration, "max-unsafe", "", cliflags.WithDynamicDefaultHelp("Maximum allowed unsafe duration (observation directories only)"))
	f.StringVar(&o.EvalTime, "eval-time", "", "Evaluation reference timestamp (RFC3339). Durations and temporal risk are measured against this time. Defaults to wall clock. (observation directories only)")
	f.BoolVar(&o.FailOnNew, "fail-on-new", o.FailOnNew, "Return exit code 3 when new findings are detected (evaluation files only)")
	f.StringVarP(&o.Format, "format", "f", o.Format, "Output format: json or text (evaluation files only)")
}

// normalize cleans user-supplied paths.
func (o *options) normalize() {
	o.Before = fsutil.CleanUserPath(o.Before)
	o.After = fsutil.CleanUserPath(o.After)
	o.ControlsDir = fsutil.CleanUserPath(o.ControlsDir)
}

// resolveMode decides the comparison from the two arguments: both
// directories or both files. It rejects a mix, and flags that the chosen
// comparison does not use.
func (o *options) resolveMode(cmd *cobra.Command) error {
	beforeDir, err := isDir(o.Before)
	if err != nil {
		return err
	}
	afterDir, err := isDir(o.After)
	if err != nil {
		return err
	}
	switch {
	case beforeDir && afterDir:
		o.mode = modeObservations
		return rejectFlags(cmd, "two observation directories", "fail-on-new", "format")
	case !beforeDir && !afterDir:
		o.mode = modeEvaluations
		return rejectFlags(cmd, "two evaluation files", "controls", "max-unsafe", "eval-time")
	}
	return &stave.FixableError{
		Err:    fmt.Errorf("%s and %s: one is a directory and the other a file", o.Before, o.After),
		Fix:    "Pass two observation directories (to evaluate and compare them) or two evaluation JSON files from `stave apply --format json` (to compare their findings).",
		Reason: "`stave diff` compares like with like, so it cannot tell which comparison you want.",
	}
}

func isDir(path string) (bool, error) {
	info, err := os.Stat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, &stave.FixableError{
				Err:    fmt.Errorf("%s: %w", path, err),
				Fix:    fmt.Sprintf("Pass an existing observation directory or evaluation JSON file instead of %q.", path),
				Reason: "`stave diff` reads both of its arguments, and there is nothing at that path.",
			}
		}
		return false, fmt.Errorf("stat %s: %w", path, err)
	}
	return info.IsDir(), nil
}

func rejectFlags(cmd *cobra.Command, what string, names ...string) error {
	var set []string
	for _, n := range names {
		if cmd.Flags().Changed(n) {
			set = append(set, "--"+n)
		}
	}
	if len(set) == 0 {
		return nil
	}
	return &stave.FixableError{
		Err:    fmt.Errorf("%s does not apply when comparing %s", strings.Join(set, ", "), what),
		Fix:    "Remove " + strings.Join(set, ", ") + ".",
		Reason: "`stave diff` uses those flags only for the other kind of input, so they would have no effect.",
	}
}

// validate ensures all required paths exist and are accessible.
func (o *options) validate() error {
	if o.mode != modeObservations {
		return nil
	}
	if err := dircheck.ValidateFlagDir("<before>", o.Before, "", nil, nil); err != nil {
		return fmt.Errorf("validate before directory: %w", err)
	}
	if err := dircheck.ValidateFlagDir("<after>", o.After, "", nil, nil); err != nil {
		return fmt.Errorf("validate after directory: %w", err)
	}
	if err := dircheck.ValidateFlagDir("--controls", o.ControlsDir, "", ui.ErrHintControlsNotAccessible, nil); err != nil {
		return fmt.Errorf("validate controls directory: %w", err)
	}
	return nil
}
