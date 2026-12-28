package diagnose

import (
	"fmt"
	"io"

	"github.com/spf13/cobra"

	"github.com/sufield/stave/cmd/cmdutil/cliflags"
	"github.com/sufield/stave/cmd/cmdutil/compose"
	diagops "github.com/sufield/stave/internal/cli/ops/diagnose"
	"github.com/sufield/stave/internal/platform/fsutil"
)

// diagnoseOptions holds the raw CLI flag values before validation.
type diagnoseOptions struct {
	Controls          compose.ControlFlags
	ObservationsDir   string
	PreviousOutput    string
	MaxUnsafeDuration string
	EvalTimeRaw       string
	Format            string
	Cases             []string
	SignalContains    string
	Template          string
	NoPager           bool
	// Captured in Prepare so ToConfig
	// does not need *cobra.Command.
	spec      compose.ControlSpec
	obsSource string
}

// BindFlags attaches the options to a Cobra command.
func (o *diagnoseOptions) BindFlags(cmd *cobra.Command) {
	f := cmd.Flags()
	o.Controls.Register(cmd, true)
	f.StringVarP(&o.ObservationsDir, "observations", "o", "observations", "Path to observation snapshots directory")
	f.StringVarP(&o.PreviousOutput, "previous-output", "p", "", "Path to existing apply output JSON (optional; if omitted, runs apply internally)")
	f.StringVar(&o.MaxUnsafeDuration, "max-unsafe", cliflags.EnvDefault("max-unsafe"), "Maximum allowed unsafe duration (e.g., 24h, 7d)")
	f.StringVar(&o.EvalTimeRaw, "eval-time", "", "Evaluation reference timestamp (RFC3339). Durations and temporal risk are measured against this time. Defaults to wall clock.")
	f.StringVarP(&o.Format, "format", "f", "text", "Output format: text or json")
	f.BoolVar(&o.NoPager, "no-pager", false, "never page output, even on a terminal")
	f.StringSliceVar(&o.Cases, "case", nil, "Filter to one or more diagnostic case values")
	f.StringVar(&o.SignalContains, "signal-contains", "", "Filter diagnostics by signal substring (case-insensitive)")
	f.StringVar(&o.Template, "template", "", "Template string for custom output formatting (supports {{.Field}}, {{range}}, {{json}})")
	cliflags.MustComplete(cmd, "format", cliflags.FormatsTextJSON...)
	cmd.MarkFlagsMutuallyExclusive("template", "format")
	cliflags.MustComplete(cmd, "case",
		string(diagops.DiagnosisScenarioExpectedNone),
		string(diagops.DiagnosisScenarioViolationEvidence),
		string(diagops.DiagnosisScenarioEmptyFindings),
	)
}

// Prepare resolves the control sources and captures what needs the command.
// Called from PreRunE — this is the only place that touches *cobra.Command.
func (o *diagnoseOptions) Prepare(cmd *cobra.Command) error {
	spec, err := o.Controls.Spec(cmd)
	if err != nil {
		return err //nolint:wrapcheck // names the flag and carries the fix (exit 2).
	}
	o.spec = spec
	o.obsSource = cliflags.Source(cmd, "observations")
	return nil
}

// ToConfig converts raw CLI options into a validated Config.
// Does not take *cobra.Command — all Cobra state was captured in Prepare.
func toConfig(o *diagnoseOptions, flags cliflags.GlobalFlags, stdout, stderr io.Writer, stdin io.Reader) (Config, error) {
	ec, err := compose.PrepareEvaluationContext(compose.EvalContextRequest{
		ObservationsDir:   o.ObservationsDir,
		ObsSource:         o.obsSource,
		MaxUnsafeDuration: o.MaxUnsafeDuration,
		EvalTimeRaw:       o.EvalTimeRaw,
		Format:            o.Format,
	})
	if err != nil {
		return Config{}, fmt.Errorf("prepare evaluation context: %w", err)
	}

	return Config{
		Controls:          o.spec,
		ObservationsDir:   ec.ObservationsDir,
		PreviousOutput:    fsutil.CleanUserPath(o.PreviousOutput),
		MaxUnsafeDuration: ec.MaxUnsafe,
		Format:            ec.Format,
		Cases:             o.Cases,
		SignalContains:    o.SignalContains,
		Template:          o.Template,
		Stdout:            stdout,
		Stderr:            stderr,
		Stdin:             stdin,
		Clock:             ec.Clock,
		Sanitizer:         flags.GetSanitizer(),
	}, nil
}
