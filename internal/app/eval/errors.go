package eval

import (
	"errors"

	appcontracts "github.com/sufield/stave/internal/core/contracts"
)

// Sentinel errors for evaluation intent checks.
var (
	// ErrNoControls is returned when the controls directory contains no valid control files.
	ErrNoControls = appcontracts.ErrNoControls

	// ErrNoSnapshots is returned when the observations directory contains no valid snapshots.
	ErrNoSnapshots = errors.New("no snapshots found")
)
