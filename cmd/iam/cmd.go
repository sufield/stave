package iam

import (
	"github.com/spf13/cobra"

	"github.com/sufield/stave/internal/platform/metadata"
)

// NewCmd constructs the `stave iam` command group.
func NewCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "iam",
		Short: "IAM policy analysis commands",
		Long:  "Grouped IAM policy analysis commands: preflight." + metadata.OfflineHelpSuffix,
		Args:  cobra.NoArgs,
	}
	cmd.AddCommand(newPreflightCmd())
	return cmd
}

func newPreflightCmd() *cobra.Command {
	opts := &preflightOptions{}
	cmd := &cobra.Command{
		Use:   "preflight <policy.json>",
		Short: "Check a draft IAM policy before you deploy it",
		Long: `Preflight checks a draft IAM policy on your machine, before you deploy it.
It needs no AWS account, no credentials and no network.

It reads the policy, works out what it grants (admin access, privilege
escalation paths, and for a role, risky trust), and runs Stave's IAM
controls on the result. Each finding names the statement that caused it.
Every run is remembered per file, so the next run lists what is new and
what you fixed. Edit, rerun, repeat until it is clean, then deploy.

Only controls a policy alone can decide are checked. The rest need the
account around the policy (other attached policies, SCPs, usage data);
preflight counts them and does not report them as passed. Run
"stave apply" on a snapshot of the account for those.

Inputs:
  <policy.json>     Permission policy: a full document, a bare Statement
                    array, or a single Statement object. Use - to read it
                    from stdin (no comparison with a previous run)
  --trust           Trust policy of the role (optional; enables trust checks)
  --as              Principal the policy is attached to: role (default), user
  --account-id      Account the role lives in (optional; enables the
                    cross-account trust checks)
  --format, -f      Output format: text (default), json
  --no-compare      Don't compare with, or remember, the previous run
  --watch           Re-check every time the policy file is saved

Outputs:
  stdout: findings, then new and fixed since the last run

Exit codes:
  0   No findings
  2   Input error (missing file, invalid policy)
  3   The policy creates at least one finding
  130 Interrupted (SIGINT)` + metadata.OfflineHelpSuffix,
		Example: `  # Check a draft policy
  stave iam preflight policy.json

  # Check a role, including its trust policy
  stave iam preflight policy.json --trust trust.json

  # Pipe a policy in
  aws iam get-policy-version --policy-arn ARN --version-id v1 \
    --query PolicyVersion.Document | stave iam preflight -

  # Re-check on every save
  stave iam preflight policy.json --watch`,
		Args:          cobra.ExactArgs(1),
		SilenceUsage:  true,
		SilenceErrors: true,
		PreRunE: func(cmd *cobra.Command, args []string) error {
			opts.PolicyPath = args[0]
			return opts.Prepare(cmd)
		},
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runPreflight(cmd, opts)
		},
	}
	addPreflightFlags(cmd, opts)
	return cmd
}
