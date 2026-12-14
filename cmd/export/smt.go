package export

import (
	"bytes"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/sufield/stave/cmd/cmdutil/cliflags"
	"github.com/sufield/stave/internal/platform/fsutil"
	"github.com/sufield/stave/pkg/stave"
)

type smtOptions struct {
	query         string
	observations  string
	formulaDir    string
	groundingPath string
}

func newSMTCmd() *cobra.Command {
	opts := &smtOptions{}

	cmd := &cobra.Command{
		Use:   "smt",
		Short: "Export an SMT-LIB query to pipe into a solver",
		Long: `Write one SMT-LIB 2 document to stdout for a solver to check. Stave
never runs a solver: pipe the output into z3, cvc5 or yices yourself.

Queries:
  universal   Do all universal security statements hold for these snapshots?

Each universal is one block, introduced by (echo "U<id> grounded=<n>")
and the formula's own (echo "U<id>: ...") label, then (check-sat).
sat means the universal is violated; unsat means it holds. grounded=0
is marked vacuous: no asset was in scope, so unsat proves nothing.
Blocks are separated by (reset).

Inputs:
  --query           query to export (required): universal
  --observations    snapshot directory (required)
  --formulas        directory of U<id>-*.smt2 formulas (default data/universals)
  --grounding-map   grounding map (default <formulas>/grounding-map.yaml)

Outputs:
  stdout: the SMT-LIB document.
  stderr: errors.

Exit Codes:
  0   Export complete
  2   Invalid input (unknown query, unreadable snapshots or formulas)`,
		Example: `  stave export smt --query universal -o ./observations | z3 -in
  stave export smt --query universal -o ./observations | cvc5 --lang smt2
  stave export smt --query universal -o ./observations > universal.smt2`,
		Args:          cobra.NoArgs,
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if opts.query != "universal" {
				return stave.NewFixableError(fmt.Errorf("unknown --query %q", opts.query),
					"Use --query universal.",
					"universal is the only query this command exports today.")
			}
			var buf bytes.Buffer
			if err := stave.ExportUniversalSMT(cmd.Context(), &buf, stave.ProveUniversalConfig{
				SnapshotsDir:  fsutil.CleanUserPath(opts.observations),
				FormulaDir:    fsutil.CleanUserPath(opts.formulaDir),
				GroundingPath: fsutil.CleanUserPath(opts.groundingPath),
			}); err != nil {
				return err //nolint:wrapcheck // facade returns a FixableError (exit 2).
			}
			if _, err := cmd.OutOrStdout().Write(buf.Bytes()); err != nil {
				return fmt.Errorf("write smt: %w", err)
			}
			return nil
		},
	}

	f := cmd.Flags()
	f.StringVar(&opts.query, "query", "", "query to export: universal (required)")
	f.StringVarP(&opts.observations, "observations", "o", "", "snapshot directory (required)")
	f.StringVar(&opts.formulaDir, "formulas", "data/universals", "directory of universal SMT-LIB formulas")
	f.StringVar(&opts.groundingPath, "grounding-map", "", "grounding map (default: <formulas>/grounding-map.yaml)")
	cliflags.MustMarkRequired(cmd, "query")
	cliflags.MustMarkRequired(cmd, "observations")

	return cmd
}
