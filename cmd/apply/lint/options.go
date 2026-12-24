package lint

import (
	"errors"
	"fmt"
	"log/slog"
	"strings"

	"github.com/spf13/cobra"
	"github.com/sufield/stave/cmd/cmdutil/cliflags"
	"github.com/sufield/stave/cmd/cmdutil/compose"
	"github.com/sufield/stave/internal/cli/ui"
	"github.com/sufield/stave/internal/platform/fsutil"
)

// resolveConfigDefaults fills --max-unsafe from STAVE_MAX_UNSAFE when the
// user did not set it on the command line.
func (o *options) resolveConfigDefaults(cmd *cobra.Command) {
	o.MaxUnsafeDuration = cliflags.ResolveMaxUnsafeEnv(cmd, o.MaxUnsafeDuration)
}

type options struct {
	// Paths
	Controls     string
	Observations string
	InputPath    string // --in
	ExemptFile   string // --exempt-file

	// Configuration
	MaxUnsafeDuration string
	EvalTimeRaw       string
	Strict            bool

	// Metadata Overrides
	Kind          string
	SchemaVersion string

	// Output/UI
	Format   string
	Template string
	FixHints bool

	// Additional checks
	Check []string

	// Staleness
	AssertRecent string

	// Display
	ShowAll bool // --all: show every warning instead of capping at 2

	// useBuiltinControls is set when --controls is absent and no controls
	// directory exists: validate against the embedded catalog.
	useBuiltinControls bool
}

// newOptions initializes defaults with zero values for config-derived fields.
// Call resolveConfigDefaults after flag parsing to fill in env-var defaults.
func newOptions() *options {
	return &options{
		Controls:     "",
		Observations: "observations",
		Format:       "text",
	}
}

func (o *options) BindFlags(cmd *cobra.Command) {
	f := cmd.Flags()
	f.StringVarP(&o.Controls, "controls", "i", o.Controls, "Path to control definitions")
	f.StringVarP(&o.Observations, "observations", "o", o.Observations, "Path to observation snapshots")
	f.StringVar(&o.MaxUnsafeDuration, "max-unsafe", "", cliflags.WithDynamicDefaultHelp("Maximum allowed unsafe duration"))
	f.StringVar(&o.EvalTimeRaw, "eval-time", "", "Evaluation reference timestamp (RFC3339). Durations and temporal risk are measured against this time. Defaults to wall clock.")
	f.StringVarP(&o.Format, "format", "f", o.Format, "Output format: text or json")
	f.BoolVar(&o.Strict, "strict", false, "Treat warnings as errors (exit 2)")
	f.BoolVar(&o.FixHints, "fix-hints", false, "Print remediation hints after issues")
	f.StringVar(&o.InputPath, "in", "", "Single input file or '-' for stdin")
	f.StringVar(&o.ExemptFile, "exempt-file", "", "Lint a risk-acceptance file (stave-acknowledgments.yaml) instead of controls and observations")
	f.StringVar(&o.SchemaVersion, "schema-version", "", "Contract schema version override")
	f.StringVar(&o.Kind, "kind", "", "Contract kind: control|observation|finding")
	f.StringVar(&o.Template, "template", "", "Custom output template")
	f.StringSliceVar(&o.Check, "check", nil, "Additional checks: collector-contract")
	f.StringVar(&o.AssertRecent, "assert-recent", "", "Fail if no snapshot newer than this duration (e.g. 48h)")
	f.BoolVar(&o.ShowAll, "all", false, "Show all warnings (default: first 2)")
}

// Prepare resolves config defaults, normalizes paths, and validates flag
// combinations. This is the single "option lifecycle" entry point called
// from PreRunE.
func (o *options) Prepare(cmd *cobra.Command) error {
	o.resolveConfigDefaults(cmd)
	return o.normalizeAndValidate(
		cmd.Flags().Changed("controls"),
		cmd.Flags().Changed("observations"),
	)
}

// normalizeAndValidate cleans user input and validates flag combinations.
func (o *options) normalizeAndValidate(controlsChanged, obsChanged bool) error {
	o.InputPath = fsutil.CleanUserPath(o.InputPath)
	if o.ExemptFile != "" {
		if o.InputPath != "" || controlsChanged || obsChanged {
			return &ui.UserError{Err: errors.New("--exempt-file lints only the acceptance file; drop --in, --controls and --observations")}
		}
		o.ExemptFile = fsutil.CleanUserPath(o.ExemptFile)
		return nil
	}
	o.Kind = strings.TrimSpace(o.Kind)
	o.SchemaVersion = strings.TrimSpace(o.SchemaVersion)

	if o.Kind != "" && o.InputPath == "" {
		return &ui.UserError{Err: errors.New("flag --kind requires --in <file>")}
	}

	singleFileMode := o.InputPath != ""

	ec, err := compose.PrepareEvaluationContext(compose.EvalContextRequest{
		ControlsDir:                o.Controls,
		ObservationsDir:            o.Observations,
		ControlsChanged:            controlsChanged,
		ObsChanged:                 obsChanged,
		SkipDirChecks:              singleFileMode,
		SkipControlsValidation:     singleFileMode,
		SkipObservationsValidation: singleFileMode,
		SkipMaxUnsafe:              true,
		SkipClock:                  true,
		SkipFormat:                 true,
		AllowBuiltinFallback:       !singleFileMode,
	})
	if err != nil {
		return fmt.Errorf("prepare evaluation context: %w", err)
	}
	o.Controls = ec.ControlsDir
	o.Observations = ec.ObservationsDir
	o.useBuiltinControls = ec.UseBuiltinControls

	return nil
}

// logEnvironment emits debug-level context information for troubleshooting.
func (o *options) logEnvironment() {
	slog.Debug("validate environment",
		"controls", o.Controls,
		"observations", o.Observations)
}
