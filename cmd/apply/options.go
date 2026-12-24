package apply

import (
	"io"
	"log/slog"

	"github.com/sufield/stave/cmd/cmdutil/cliflags"
)

// cobraState holds all values extracted from *cobra.Command.
// Populated once in RunE; all downstream functions are cobra-free.
// Context is not stored here — it flows through function parameters.
// Flag-explicitness bits (controlsSet / formatSet / obsSet) live on
// Options instead, captured in PreRunE.
type cobraState struct {
	Logger      *slog.Logger
	Stdout      io.Writer
	Stderr      io.Writer
	Stdin       io.Reader
	GlobalFlags cliflags.GlobalFlags
}

// RunConfig holds the resolved execution state. The raw flag strings stay
// on Options (parsing happens in the facade).
type RunConfig struct {
	// Resolved directory paths.
	ControlsDir     string
	ObservationsDir string

	// UseBuiltinCatalog is set when --controls was not given and no
	// controls/ directory exists: evaluate against the embedded catalog.
	UseBuiltinCatalog bool
}
