package export

import (
	"bytes"
	"fmt"
	"strings"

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
	controls      string
	principal     string
	action        string
	resource      string
	invariantID   string
}

func newSMTCmd() *cobra.Command {
	opts := &smtOptions{}

	cmd := &cobra.Command{
		Use:   "smt",
		Short: "Export an SMT-LIB query to pipe into a solver",
		Long: `Write one SMT-LIB 2 document to stdout for a solver to check. Stave
never runs a solver: pipe the output into z3, cvc5 or yices yourself.

Queries:
  universal      Do all universal security statements hold for these snapshots?
  compatibility  Can --principal perform --action on --resource?
  reachability   Can --principal reach --resource through role assumptions (up to 5 hops)?
  conflict       Is any request matched by both an Allow and a Deny?
  choke-point    Which single Allow statement, if removed, breaks every path
                 from --principal to --resource?
  invariant      Can any input trigger the unsafe condition of control --invariant?

Every (check-sat) is preceded by an (echo) label that says what sat and
unsat mean, so the solver's raw output explains itself.

universal: each universal is one block, introduced by
(echo "U<id> grounded=<n>") and the formula's own (echo "U<id>: ...")
label. sat means the universal is violated; unsat means it holds.
grounded=0 is marked vacuous: no asset was in scope, so unsat proves
nothing. Blocks are separated by (reset).

IAM queries: one (push 1) ... (check-sat) (pop 1) block per check.
reachability has one block per role chain; choke-point has one block
per Allow statement with that statement removed. A "; model coverage"
comment lists which policy layers are and are not modeled.

Inputs:
  --query           query to export (required)
  --observations    snapshot directory (required)
  --formulas        universal: directory of U<id>-*.smt2 formulas (default data/universals)
  --grounding-map   universal: grounding map (default <formulas>/grounding-map.yaml)
  --controls        IAM queries: control directory (default: built-in catalog)
  --principal       compatibility, reachability, choke-point
  --action          compatibility
  --resource        compatibility, reachability, choke-point
  --invariant       invariant: control ID

Outputs:
  stdout: the SMT-LIB document.
  stderr: errors.

Exit Codes:
  0   Export complete
  2   Invalid input (unknown query, missing query flag, unreadable
      snapshots or formulas, or a principal, action, resource or
      control that is not in the snapshot or catalog)`,
		Example: `  stave export smt --query universal -o ./observations | z3 -in
  stave export smt --query compatibility -o ./observations \
    --principal arn:aws:iam::111122223333:role/app --action s3:GetObject \
    --resource arn:aws:s3:::data/* | z3 -in
  stave export smt --query reachability -o ./observations \
    --principal arn:aws:iam::111122223333:user/alice --resource arn:aws:s3:::data/* | cvc5 --lang smt2
  stave export smt --query conflict -o ./observations > conflict.smt2`,
		Args:          cobra.NoArgs,
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var buf bytes.Buffer
			var err error
			if opts.query == "universal" {
				err = stave.ExportUniversalSMT(cmd.Context(), &buf, stave.ProveUniversalConfig{
					SnapshotsDir:  fsutil.CleanUserPath(opts.observations),
					FormulaDir:    fsutil.CleanUserPath(opts.formulaDir),
					GroundingPath: fsutil.CleanUserPath(opts.groundingPath),
				})
			} else {
				err = stave.ExportSMT(cmd.Context(), &buf, stave.ExportSMTConfig{
					SnapshotsDir: fsutil.CleanUserPath(opts.observations),
					ControlsDir:  fsutil.CleanUserPath(opts.controls),
					Query:        opts.query,
					Principal:    opts.principal,
					Action:       opts.action,
					Resource:     opts.resource,
					InvariantID:  opts.invariantID,
				})
			}
			if err != nil {
				return err //nolint:wrapcheck // facade returns a FixableError (exit 2).
			}
			if _, err := cmd.OutOrStdout().Write(buf.Bytes()); err != nil {
				return fmt.Errorf("write smt: %w", err)
			}
			return nil
		},
	}

	f := cmd.Flags()
	f.StringVar(&opts.query, "query", "", "query to export: universal, "+strings.Join(stave.SMTQueries, ", ")+" (required)")
	f.StringVarP(&opts.observations, "observations", "o", "", "snapshot directory (required)")
	f.StringVar(&opts.formulaDir, "formulas", "data/universals", "directory of universal SMT-LIB formulas")
	f.StringVar(&opts.groundingPath, "grounding-map", "", "grounding map (default: <formulas>/grounding-map.yaml)")
	f.StringVarP(&opts.controls, "controls", "i", "", "control directory for IAM queries (default: built-in catalog)")
	f.StringVar(&opts.principal, "principal", "", "principal ARN (compatibility, reachability, choke-point)")
	f.StringVar(&opts.action, "action", "", "action (compatibility)")
	f.StringVar(&opts.resource, "resource", "", "resource ARN (compatibility, reachability, choke-point)")
	f.StringVar(&opts.invariantID, "invariant", "", "control ID (invariant)")
	cliflags.MustMarkRequired(cmd, "query")
	cliflags.MustMarkRequired(cmd, "observations")

	return cmd
}
