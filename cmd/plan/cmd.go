// Package plan implements `stave plan`: a read-only coverage preview. Before
// collection it shows which controls would evaluate for a set of AWS services
// or a pack; after collection (--observations) it reports what the catalog
// can and cannot evaluate; --packs lists the concern packs. It never runs an
// evaluation and never touches AWS.
package plan

import (
	"github.com/spf13/cobra"

	"github.com/sufield/stave/cmd/cmdutil"
)

// NewCmd constructs the `stave plan` command.
func NewCmd() *cobra.Command {
	opts := &options{}
	cmd := &cobra.Command{
		Use:   "plan",
		Short: "Preview coverage: which controls can evaluate, before or after collection",
		Long: `Plan previews coverage without running an evaluation. Pick one mode:

  --services iam,s3   Before collecting: what a transform must emit. One
  --pack <name>       row per control that would evaluate for these
                      services (or a concern pack), asset type it applies
                      to, and observation field it reads.
  --observations DIR  After collecting: the observed asset types and, per
                      control and per chain, whether it can fire against
                      them (can_fire, blocked or indeterminate) and what
                      blocks it, plus missing_fields: one row per control,
                      observed asset type and field it reads that no
                      snapshot carries. Rows only; aggregate downstream.
  --packs             List the concern packs and, in JSON, the controls each
                      resolves to.

Plan reports rows only; count or group them downstream (e.g. DuckDB on
--format json).

Plan is advisory. Distinct from "stave lint", which checks that a
snapshot is well-formed and ready to evaluate.

Concern packs are named cross-cutting groupings of controls (e.g. "entropy",
"quick"). "stave apply --pack <name>" scopes an evaluation to one;
"stave plan --pack <name>" lists the data it needs.

With --observations, controls without applicable_asset_types are
"indeterminate": they cannot be classified statically.

Inputs:  --controls, -i (catalog to resolve against; default: builtin);
         --chains (with --observations); --format, -f (text|json).

Exit codes: 0 = success, 2 = input error, 4 = internal, 130 = SIGINT.`,
		Example: `  # What will Stave check for these services?
  stave plan --services iam,s3,ec2

  # Preview a named pack
  stave plan --pack entropy --format json

  # What can the catalog evaluate against collected snapshots?
  stave plan --observations ./my-snapshot --format json

  # List concern packs
  stave plan --packs`,
		Args:          cobra.NoArgs,
		Annotations:   map[string]string{cmdutil.AnnotationSanitizeAware: "true"},
		SilenceUsage:  true,
		SilenceErrors: true,
		PreRunE:       func(cmd *cobra.Command, _ []string) error { return opts.Prepare(cmd) },
		RunE:          func(cmd *cobra.Command, _ []string) error { return run(cmd, opts) },
	}
	addFlags(cmd, opts)
	return cmd
}
