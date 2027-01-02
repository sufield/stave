package diff

import (
	"errors"
	"fmt"
	"os"

	"github.com/sufield/stave/cmd/cmdutil/compose"

	"github.com/spf13/cobra"
	"github.com/sufield/stave/cmd/cmdutil/cliflags"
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
	modeDriftLatest              // --drift: the latest two snapshots in --observations
	modeDriftFiles               // --drift: two snapshot files
)

// driftOnly are the flags that only --drift uses.
var driftOnly = []string{"observations", "change-type", "asset-type", "asset-id", "no-pager"}

// options represents the raw CLI flag inputs.
type options struct {
	Before            string
	After             string
	Controls          compose.ControlFlags
	spec              compose.ControlSpec
	MaxUnsafeDuration string
	EvalTime          string
	FailOnNew         bool
	Format            string
	mode              mode

	// --drift: compare raw snapshots, without evaluating them.
	Drift           bool
	ObservationsDir string
	ChangeTypes     []string
	AssetTypes      []string
	AssetID         string
	NoPager         bool
}

func newOptions() *options {
	return &options{
		FailOnNew:       true,
		Format:          "json",
		ObservationsDir: "observations",
	}
}

func (o *options) BindFlags(cmd *cobra.Command) {
	f := cmd.Flags()

	o.Controls.Register(cmd, true)
	f.StringVar(&o.MaxUnsafeDuration, "max-unsafe", cliflags.EnvDefault("max-unsafe"), "Maximum allowed unsafe duration (observation directories only)")
	f.StringVar(&o.EvalTime, "eval-time", "", "Evaluation reference timestamp (RFC3339). Durations and temporal risk are measured against this time. Defaults to wall clock. (observation directories only)")
	f.BoolVar(&o.FailOnNew, "fail-on-new", o.FailOnNew, "Return exit code 3 for new findings, and 5 when safety is not proven; false only reports (evaluation files only)")
	f.StringVarP(&o.Format, "format", "f", o.Format, "Output format: json or text (evaluation files: default json; --drift: default text)")
	f.BoolVar(&o.Drift, "drift", false, "Compare snapshots for asset changes (added, removed, modified) without evaluating them")
	f.StringVarP(&o.ObservationsDir, "observations", "o", o.ObservationsDir, "With --drift and no arguments: compare the latest two snapshots in this directory")
	f.StringSliceVar(&o.ChangeTypes, "change-type", nil, "With --drift: filter changes: PROVISIONED, DECOMMISSIONED, RECONFIGURED")
	f.StringSliceVar(&o.AssetTypes, "asset-type", nil, "With --drift: filter by asset type")
	f.StringVar(&o.AssetID, "asset-id", "", "With --drift: filter by asset ID substring")
	f.BoolVar(&o.NoPager, "no-pager", false, "With --drift: never page output, even on a terminal")
}

// resolveDrift picks the --drift comparison from the argument count: two
// snapshot files, or none to compare the latest two in --observations.
func (o *options) resolveDrift(cmd *cobra.Command, args []string) error {
	if err := cliflags.RejectFlags(cmd, "--drift", "controls", "exclude-controls", "max-unsafe", "eval-time", "fail-on-new"); err != nil {
		return err //nolint:wrapcheck // names both flags (exit 2).
	}
	if !cliflags.IsSet(cmd, "format") {
		o.Format = "text"
	}
	switch len(args) {
	case 0:
		o.mode = modeDriftLatest
		o.ObservationsDir = fsutil.CleanUserPath(o.ObservationsDir)
		return compose.CheckObservations(cmd, o.ObservationsDir) //nolint:wrapcheck // names the flag and carries the fix (exit 2).
	case 2:
		o.mode = modeDriftFiles
		o.Before, o.After = fsutil.CleanUserPath(args[0]), fsutil.CleanUserPath(args[1])
		return cliflags.RejectFlags(cmd, "two snapshot files", "observations", "change-type", "asset-type", "asset-id") //nolint:wrapcheck // names both flags (exit 2).
	}
	return &ui.UserError{Err: fmt.Errorf("--drift takes two snapshot files, or no arguments with --observations; got %d argument(s)", len(args))}
}

// normalize cleans user-supplied paths.
func (o *options) normalize() {
	o.Before = fsutil.CleanUserPath(o.Before)
	o.After = fsutil.CleanUserPath(o.After)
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
		if err = cliflags.RejectFlags(cmd, "two observation directories", "fail-on-new", "format"); err != nil {
			return err //nolint:wrapcheck // names both flags (exit 2).
		}
		o.spec, err = o.Controls.Spec(cmd)
		return err //nolint:wrapcheck // names the flag and carries the fix (exit 2).
	case !beforeDir && !afterDir:
		o.mode = modeEvaluations
		return cliflags.RejectFlags(cmd, "two evaluation files", "controls", "exclude-controls", "max-unsafe", "eval-time") //nolint:wrapcheck // names both flags (exit 2).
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
				Err:    fmt.Errorf("%s: %w", path, os.ErrNotExist),
				Fix:    fmt.Sprintf("Pass an existing observation directory or evaluation JSON file instead of %q.", path),
				Reason: "`stave diff` reads both of its arguments, and there is nothing at that path.",
			}
		}
		return false, ui.FileError("read", path, err)
	}
	return info.IsDir(), nil
}

// validate ensures all required paths exist and are accessible.
func (o *options) validate() error {
	if o.mode != modeObservations {
		return nil
	}
	if err := dircheck.ValidateFlagDir("<before>", o.Before, nil); err != nil {
		return fmt.Errorf("validate before directory: %w", err)
	}
	if err := dircheck.ValidateFlagDir("<after>", o.After, nil); err != nil {
		return fmt.Errorf("validate after directory: %w", err)
	}
	return nil
}
