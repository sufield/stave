package verifycmd

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/spf13/cobra"

	"github.com/sufield/stave/internal/cli/ui"
	"github.com/sufield/stave/pkg/stave"
	tmpl "github.com/sufield/stave/pkg/stave/template"
)

// NewCmd constructs the template verify command.
func NewCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "verify [template-name]",
		Short: "Verify a template's fixture produces expected findings",
		Long: `Run the template's fixture snapshot through its control and chain
selection. Compare actual findings against expected findings using
semantic matching — not line-by-line diff.

Two findings match when their match_keys fields are equal (default:
control_id + resource_id). All execution metadata (timestamps, scan
IDs, finding UUIDs) is ignored.

Inputs:
  template-name       Name of the template to verify (positional)

Outputs:
  stdout              Verification result (PASS/FAIL with details)

Exit Codes:
  0   Verification passed
  3   Verification failed (missing or unexpected findings)
  2   Invalid input (template not found)
  4   Internal error`,
		Example: `  # Verify a specific template
  stave template verify bucket-hijacking-assessment`,
		Args:          cobra.MaximumNArgs(1),
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) == 0 {
				return &ui.UserError{Err: errors.New("template name required")}
			}
			return runVerify(cmd.Context(), cmd.OutOrStdout(), args[0])
		},
	}

	return cmd
}

func runVerify(ctx context.Context, w io.Writer, name string) error {
	all, err := tmpl.LoadAll("", tmpl.BuiltinFS())
	if err != nil {
		return fmt.Errorf("load templates: %w", err)
	}
	var target *tmpl.Template
	for i := range all {
		if all[i].Metadata.Name == name {
			target = &all[i]
			break
		}
	}
	if target == nil {
		return &ui.UserError{Err: fmt.Errorf("template %q not found", name)}
	}

	fmt.Fprintf(w, "Verifying template: %s\n", name)
	res, err := stave.VerifyTemplate(ctx, *target, tmpl.BuiltinFS())
	if err != nil {
		return err //nolint:wrapcheck // facade already wraps
	}
	fmt.Fprintf(w, "  Expected %d, found %d, matched %d\n", res.ExpectedCount, res.ActualCount, res.MatchedCount)
	for _, f := range res.Missing {
		fmt.Fprintf(w, "  MISSING     %s on %s\n", f.ControlID, f.ResourceID)
	}
	for _, f := range res.Unexpected {
		fmt.Fprintf(w, "  UNEXPECTED  %s on %s\n", f.ControlID, f.ResourceID)
	}
	if !res.Pass() {
		fmt.Fprintln(w, "FAIL")
		return ui.ErrViolationsFound
	}
	fmt.Fprintln(w, "PASS")
	return nil
}
