package gate

import (
	"github.com/spf13/cobra"
	"github.com/sufield/stave/cmd/cmdutil/compose"

	"github.com/sufield/stave/cmd/cmdutil/cliflags"
)

// Options holds the raw CLI flag values before validation.
type Options struct {
	Policy            string
	InPath            string
	BaselinePath      string
	Controls          compose.ControlFlags
	spec              compose.ControlSpec
	ObservationsDir   string
	MaxUnsafeDuration string
	AcceptanceFile    string
	EvalTime          string
	Format            string
}

// DefaultOptions returns the standard defaults for the gate command.
// Config-derived fields (Policy, MaxUnsafeDuration) start as zero values;
// call Prepare after flag parsing to fill them from STAVE_* env vars.
func DefaultOptions() Options {
	return Options{
		InPath:          "output/evaluation.json",
		BaselinePath:    "output/baseline.json",
		ObservationsDir: "observations",
		Format:          "text",
	}
}

// Prepare resolves env-var defaults. Called from PreRunE.
func (o *Options) Prepare(cmd *cobra.Command) error {
	o.Policy = cliflags.ResolveCIFailurePolicyEnv(cmd, o.Policy)
	o.MaxUnsafeDuration = cliflags.ResolveMaxUnsafeEnv(cmd, o.MaxUnsafeDuration)
	spec, err := o.Controls.Spec(cmd)
	if err != nil {
		return err //nolint:wrapcheck // names the flag and carries the fix (exit 2).
	}
	o.spec = spec
	return nil
}

// BindFlags attaches the options to a Cobra command.
func (o *Options) BindFlags(cmd *cobra.Command) {
	f := cmd.Flags()
	f.StringVar(&o.Policy, "policy", "", cliflags.WithDynamicDefaultHelp("CI failure policy mode: fail_on_any_violation, fail_on_new_violation, fail_on_overdue_upcoming"))
	f.StringVar(&o.InPath, "in", o.InPath, "Path to evaluation JSON, or - for stdin (required for fail_on_any_violation and fail_on_new_violation)")
	f.StringVar(&o.BaselinePath, "baseline", o.BaselinePath, "Path to baseline JSON (required for fail_on_new_violation)")
	o.Controls.Register(cmd, true)
	f.StringVarP(&o.ObservationsDir, "observations", "o", o.ObservationsDir, "Path to observation snapshots directory (used by fail_on_overdue_upcoming)")
	f.StringVar(&o.MaxUnsafeDuration, "max-unsafe", "", cliflags.WithDynamicDefaultHelp("How long an asset may stay unsafe, for controls without their own limit (used by fail_on_overdue_upcoming)"))
	f.StringVar(&o.AcceptanceFile, "acknowledgment-file", "", "Path to the acceptance file written by stave exempt; accepted risks don't fail fail_on_overdue_upcoming")
	f.StringVar(&o.EvalTime, "eval-time", "", "Evaluation reference timestamp (RFC3339). Durations and temporal risk are measured against this time. Defaults to wall clock.")
	f.StringVarP(&o.Format, "format", "f", o.Format, "Output format: text or json")
}
