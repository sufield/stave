package eval

import (
	"errors"
	"fmt"

	appcontracts "github.com/sufield/stave/internal/core/contracts"
)

// Sentinel errors for evaluation intent checks.
var (
	// ErrNoControls is returned when the controls directory contains no valid control files.
	ErrNoControls = appcontracts.ErrNoControls

	// ErrNoSnapshots is returned when the observations directory contains no valid snapshots.
	ErrNoSnapshots = errors.New("no snapshots found")
)

// noSnapshots is the error for a folder of the user without a snapshot to evaluate.
func noSnapshots(what, dir string) error {
	return appcontracts.NewFixableError(fmt.Errorf("%w: %s in %s", ErrNoSnapshots, what, dir),
		"Give the folder that holds the obs.v0.1 JSON files itself, not its parent.",
		"Without a snapshot there is nothing to check.")
}
