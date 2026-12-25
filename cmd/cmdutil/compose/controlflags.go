package compose

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/sufield/stave/cmd/cmdutil/cliflags"
	"github.com/sufield/stave/cmd/cmdutil/dircheck"
	"github.com/sufield/stave/internal/adapters/controls/controlset"
	"github.com/sufield/stave/internal/cli/ui"
	"github.com/sufield/stave/internal/env"
)

// ControlSpec is the resolved --controls / --exclude-controls value.
type ControlSpec = controlset.Spec

// ControlFlags are the --controls and --exclude-controls flags every
// command that evaluates controls shares.
type ControlFlags struct {
	Sources []string
	Exclude []string
}

// Register adds --controls (-i): repeatable and comma-separated, each a
// control directory or "builtin". With exclude it also adds
// --exclude-controls.
func (f *ControlFlags) Register(cmd *cobra.Command, exclude bool) {
	cmd.Flags().StringSliceVarP(&f.Sources, cliflags.FlagControls, cliflags.FlagControlsShort, nil,
		`Control sources: a directory of control YAML, or "builtin" for the built-in catalog (repeatable or comma-separated; default: builtin). Example: --controls builtin,./my-controls`)
	if exclude {
		cmd.Flags().StringSliceVar(&f.Exclude, "exclude-controls", nil,
			"Control IDs to leave out of the run (comma-separated); each must be in the loaded controls")
	}
}

// Spec resolves the flags: --controls, or STAVE_CONTROLS when the flag is
// not set, with repeated sources dropped. Every directory must exist.
func (f *ControlFlags) Spec(cmd *cobra.Command) (controlset.Spec, error) {
	sources := f.Sources
	if !cliflags.ControlsFlagChanged(cmd) {
		if v := env.Controls.Value(); v != "" {
			sources = strings.Split(v, ",")
		}
	}
	spec := controlset.New(sources, f.Exclude)
	for _, dir := range spec.Dirs() {
		if err := dircheck.ValidateFlagDir("--controls", dir, ui.ErrHintControlsNotAccessible); err != nil {
			return controlset.Spec{}, fmt.Errorf("validate controls dir: %w", err)
		}
	}
	return spec, nil
}
