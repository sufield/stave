package compose

import (
	"errors"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/sufield/stave/cmd/cmdutil/cliflags"
	"github.com/sufield/stave/cmd/cmdutil/dircheck"
	"github.com/sufield/stave/internal/adapters/controls/controlset"
	ctlyaml "github.com/sufield/stave/internal/adapters/controls/yaml"
	"github.com/sufield/stave/internal/cli/ui"
	appcontracts "github.com/sufield/stave/internal/core/contracts"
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

// Spec resolves the flags, with repeated sources dropped. Every directory must
// exist.
func (f *ControlFlags) Spec(cmd *cobra.Command) (controlset.Spec, error) {
	spec := controlset.New(f.Sources, f.Exclude)
	for _, dir := range spec.Dirs() {
		if err := dircheck.ValidateFlagDir(cliflags.Source(cmd, cliflags.FlagControls), dir, ui.ErrHintControlsNotAccessible); err != nil {
			if fixable, ok := errors.AsType[*appcontracts.FixableError](err); ok {
				fixable.Err = fmt.Errorf("%w; %s", fixable.Err, ctlyaml.ExpectedControls)
			}
			return controlset.Spec{}, fmt.Errorf("validate controls dir: %w", err)
		}
	}
	return spec, nil
}

// CheckObservations fails, with exit code 2, when dir isn't a directory. The
// error names --observations or the variable, whichever gave the value.
func CheckObservations(cmd *cobra.Command, dir string) error {
	if err := dircheck.ValidateFlagDir(cliflags.Source(cmd, "observations"), dir, ui.ErrHintObservationsNotAccessible); err != nil {
		return fmt.Errorf("validate observations dir: %w", err)
	}
	return nil
}
