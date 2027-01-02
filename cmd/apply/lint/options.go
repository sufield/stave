package lint

import (
	"fmt"
	"log/slog"
	"os"
	"strings"

	"github.com/spf13/cobra"
	"github.com/sufield/stave/cmd/cmdutil/cliflags"
	"github.com/sufield/stave/cmd/cmdutil/compose"
	"github.com/sufield/stave/internal/platform/fsutil"
)

type options struct {
	// Paths
	Controls     compose.ControlFlags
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

	// spec is the resolved --controls.
	spec compose.ControlSpec
}

func newOptions() *options {
	return &options{
		Observations: "observations",
		Format:       "text",
	}
}

func (o *options) BindFlags(cmd *cobra.Command) {
	f := cmd.Flags()
	o.Controls.Register(cmd, false)
	f.StringVarP(&o.Observations, "observations", "o", o.Observations, "Path to observation snapshots")
	f.StringVar(&o.MaxUnsafeDuration, "max-unsafe", cliflags.EnvDefault("max-unsafe"), "Maximum allowed unsafe duration")
	f.StringVar(&o.EvalTimeRaw, "eval-time", "", "Evaluation reference timestamp (RFC3339). Durations and temporal risk are measured against this time. Defaults to wall clock.")
	f.StringVarP(&o.Format, "format", "f", o.Format, "Output format: text, json or sarif")
	f.BoolVar(&o.Strict, "strict", false, "Treat warnings as errors (exit 2)")
	f.BoolVar(&o.FixHints, "fix-hints", false, "Print remediation hints after issues")
	f.StringVar(&o.InputPath, "in", "", "Single input file, a folder of controls (with --kind control), or '-' for stdin")
	f.StringVar(&o.ExemptFile, "exempt-file", "", "Lint a risk-acceptance file (stave-acknowledgments.yaml) instead of controls and observations")
	f.StringVar(&o.SchemaVersion, "schema-version", "", "Contract schema version override")
	f.StringVar(&o.Kind, "kind", "", "Contract kind: control|observation|finding")
	f.StringVar(&o.Template, "template", "", "Custom output template")
	f.StringSliceVar(&o.Check, "check", nil, "Additional checks: collector-contract")
	f.StringVar(&o.AssertRecent, "assert-recent", "", "Fail if the newest snapshot of any collector is older than this duration (e.g. 48h)")
	f.BoolVar(&o.ShowAll, "all", false, "Show all warnings, not only the first 2")
	cliflags.MustComplete(cmd, "format", cliflags.FormatsTextJSONSARIF...)
	cliflags.MustComplete(cmd, "check", "collector-contract")
	cmd.MarkFlagsMutuallyExclusive("template", "format")
}

// Prepare normalizes paths and validates flag
// combinations. This is the single "option lifecycle" entry point called
// from PreRunE.
func (o *options) Prepare(cmd *cobra.Command) error {
	if err := o.rejectUnused(cmd); err != nil {
		return err
	}
	if o.InputPath == "" && o.ExemptFile == "" {
		spec, err := o.Controls.Spec(cmd)
		if err != nil {
			return err //nolint:wrapcheck // names the flag and carries the fix (exit 2).
		}
		o.spec = spec
	}
	return o.normalizeAndValidate(cliflags.Source(cmd, "observations"))
}

// rejectUnused refuses the flags that the chosen input doesn't use.
func (o *options) rejectUnused(cmd *cobra.Command) error {
	project := []string{"controls", "observations", "max-unsafe", "eval-time", "assert-recent"}
	switch {
	case o.ExemptFile != "":
		return cliflags.RejectFlags(cmd, "--exempt-file", append(project, "in", "kind", "schema-version", "check", "format", "template", "fix-hints")...) //nolint:wrapcheck // names both flags (exit 2).
	case o.InputPath != "":
		if info, err := os.Stat(o.InputPath); err == nil && info.IsDir() {
			return cliflags.RejectFlags(cmd, "--in <folder>", append(project, "schema-version", "check")...) //nolint:wrapcheck // names both flags (exit 2).
		}
		if err := cliflags.RejectFlags(cmd, "--in", project...); err != nil {
			return err //nolint:wrapcheck // names both flags (exit 2).
		}
		if strings.TrimSpace(o.Kind) != "" {
			return nil
		}
		return cliflags.RequireWith(cmd, "kind", "schema-version") //nolint:wrapcheck // names both flags (exit 2).
	}
	return cliflags.RequireWith(cmd, "in", "kind", "schema-version") //nolint:wrapcheck // names both flags (exit 2).
}

// normalizeAndValidate cleans user input and validates flag combinations.
func (o *options) normalizeAndValidate(obsSource string) error {
	o.InputPath = fsutil.CleanUserPath(o.InputPath)
	if o.ExemptFile != "" {
		o.ExemptFile = fsutil.CleanUserPath(o.ExemptFile)
		return nil
	}
	o.Kind = strings.TrimSpace(o.Kind)
	o.SchemaVersion = strings.TrimSpace(o.SchemaVersion)

	singleFileMode := o.InputPath != ""

	ec, err := compose.PrepareEvaluationContext(compose.EvalContextRequest{
		ObservationsDir:            o.Observations,
		ObsSource:                  obsSource,
		SkipDirChecks:              singleFileMode,
		SkipObservationsValidation: singleFileMode,
		SkipMaxUnsafe:              true,
		SkipClock:                  true,
		SkipFormat:                 true,
	})
	if err != nil {
		return fmt.Errorf("prepare evaluation context: %w", err)
	}
	o.Observations = ec.ObservationsDir

	return nil
}

// logEnvironment emits debug-level context information for troubleshooting.
func (o *options) logEnvironment() {
	slog.Debug("validate environment",
		"controls", o.spec.String(),
		"observations", o.Observations)
}
