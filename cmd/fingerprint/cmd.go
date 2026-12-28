package fingerprint

import (
	"context"
	"fmt"
	"io"

	"github.com/sufield/stave/cmd/cmdutil"
	"github.com/sufield/stave/cmd/cmdutil/compose"

	"github.com/spf13/cobra"

	"github.com/sufield/stave/cmd/cmdutil/cliflags"
	diagops "github.com/sufield/stave/internal/cli/ops/diagnose"
	"github.com/sufield/stave/internal/cli/ui"
)

type options struct {
	Controls compose.ControlFlags
	Format   string
}

// NewCmd constructs `stave diagnose fingerprint`.
func NewCmd() *cobra.Command {
	opts := &options{}
	cmd := &cobra.Command{
		Use:   "fingerprint",
		Short: "Show the policy fingerprint preimage and diagnosis",
		Long: `Print the exact bytes that feed the policy fingerprint SHA256,
plus diagnostic flags for each component. Use this to verify
that the fingerprint certifies what you expect.

Text mode (default): prints the preimage lines verbatim, then
the sha256 fingerprint.

JSON mode: machine-readable with diagnosis flags:
  eval_version_present  — is the engine version in the hashed bytes?
  asset_types_hashed    — per control, did scope contribute to the hash?

Exit codes:
  0   success
  2   input error (bad flag, missing controls directory)
  4   internal error (control load failure)`,
		Example: `  stave diagnose fingerprint
  stave diagnose fingerprint --controls ./my-controls --format json`,
		Args:          cobra.NoArgs,
		Annotations:   map[string]string{cmdutil.AnnotationSanitizeAware: "true"},
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			spec, err := opts.Controls.Spec(cmd)
			if err != nil {
				return err //nolint:wrapcheck // names the flag and carries the fix (exit 2).
			}
			return runExplain(cmd.Context(), cmd.OutOrStdout(), spec, opts.Format)
		},
	}
	opts.Controls.Register(cmd, true)
	cmd.Flags().StringVarP(&opts.Format, cliflags.FlagFormat, "f", "text", "output format: text | json")
	cliflags.MustComplete(cmd, cliflags.FlagFormat, cliflags.FormatsTextJSON...)
	return cmd
}

func runExplain(ctx context.Context, w io.Writer, spec compose.ControlSpec, format string) error {
	result, err := diagops.FingerprintExplain(ctx, spec)
	if err != nil {
		return fmt.Errorf("diagnose fingerprint: %w", err)
	}

	r, rerr := NewRenderer(format)
	if rerr != nil {
		return &ui.UserError{Err: rerr}
	}
	if err := r.Render(w, result); err != nil {
		return fmt.Errorf("render output: %w", err)
	}
	return nil
}
