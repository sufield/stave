package apply

import (
	"cmp"
	"fmt"

	"github.com/sufield/stave/cmd/cmdutil/dircheck"
	"github.com/sufield/stave/internal/cli/ui"
)

// Resolve transforms raw CLI options into a RunConfig.
// Pure function — reads from o and cs, writes nothing.
func Resolve(o *Options, _ cobraState) (RunConfig, error) {
	observationsDir := o.ObservationsDir
	if observationsDir != "-" {
		if err := dircheck.ValidateFlagDir(cmp.Or(o.obsSource, "--observations"), observationsDir, ui.ErrHintObservationsNotAccessible); err != nil {
			return RunConfig{}, fmt.Errorf("validate observations directory: %w", err)
		}
	}
	return RunConfig{Controls: o.spec, ObservationsDir: observationsDir}, nil
}
