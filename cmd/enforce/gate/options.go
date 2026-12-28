package gate

import (
	"github.com/spf13/cobra"

	"github.com/sufield/stave/cmd/cmdutil/cliflags"
	"github.com/sufield/stave/cmd/cmdutil/compose"
	ciops "github.com/sufield/stave/internal/cli/ops/ci"
	"github.com/sufield/stave/internal/cli/ui"
	"github.com/sufield/stave/internal/platform/fsutil"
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
func DefaultOptions() Options {
	return Options{
		InPath:          "output/evaluation.json",
		BaselinePath:    "output/baseline.json",
		ObservationsDir: "observations",
		Format:          "text",
	}
}

// Prepare refuses the flags that the policy doesn't use, and checks the folders
// that fail_on_overdue_upcoming evaluates. Called from PreRunE.
func (o *Options) Prepare(cmd *cobra.Command) error {
	with := cliflags.Source(cmd, "policy") + " " + o.Policy
	evaluates := []string{"controls", "exclude-controls", "observations", "max-unsafe", "acknowledgment-file"}
	policy, err := ciops.ParseEnforcementGate(o.Policy)
	if err != nil {
		return &ui.UserError{Err: err}
	}
	switch policy {
	case ciops.GateStrict:
		return cliflags.RejectFlags(cmd, with, append(evaluates, "baseline")...) //nolint:wrapcheck // names both flags (exit 2).
	case ciops.GateRegression:
		return cliflags.RejectFlags(cmd, with, evaluates...) //nolint:wrapcheck // names both flags (exit 2).
	}
	if err = cliflags.RejectFlags(cmd, with, "in", "baseline"); err != nil {
		return err //nolint:wrapcheck // names both flags (exit 2).
	}
	if err = compose.CheckObservations(cmd, fsutil.CleanUserPath(o.ObservationsDir)); err != nil {
		return err //nolint:wrapcheck // names the flag and carries the fix (exit 2).
	}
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
	f.StringVar(&o.Policy, "policy", cliflags.EnvDefault("policy"), "CI failure policy mode: fail_on_any_violation, fail_on_new_violation, fail_on_overdue_upcoming")
	f.StringVar(&o.InPath, "in", o.InPath, "Path to evaluation JSON, or - for stdin (required for fail_on_any_violation and fail_on_new_violation)")
	f.StringVar(&o.BaselinePath, "baseline", o.BaselinePath, "Path to baseline JSON (required for fail_on_new_violation)")
	o.Controls.Register(cmd, true)
	f.StringVarP(&o.ObservationsDir, "observations", "o", o.ObservationsDir, "Path to observation snapshots directory (used by fail_on_overdue_upcoming)")
	f.StringVar(&o.MaxUnsafeDuration, "max-unsafe", cliflags.EnvDefault("max-unsafe"), "How long an asset may stay unsafe, for controls without their own limit (used by fail_on_overdue_upcoming)")
	f.StringVar(&o.AcceptanceFile, "acknowledgment-file", "", "Path to the acceptance file written by stave exempt; accepted risks don't fail fail_on_overdue_upcoming")
	f.StringVar(&o.EvalTime, "eval-time", "", "Evaluation reference timestamp (RFC3339). Durations and temporal risk are measured against this time. Defaults to wall clock.")
	f.StringVarP(&o.Format, "format", "f", o.Format, "Output format: text or json")
}
