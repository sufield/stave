package export

import (
	"errors"
	"fmt"
	"io"

	"github.com/spf13/cobra"

	"github.com/sufield/stave/cmd/cmdutil"
	"github.com/sufield/stave/cmd/cmdutil/cliflags"
	"github.com/sufield/stave/internal/cli/ui"
	"github.com/sufield/stave/internal/platform/fsutil"
	"github.com/sufield/stave/pkg/stave"
)

const (
	asffAccountFlag = "account-id"
	asffRegionFlag  = "region"
)

type asffOptions struct {
	assessmentPath string
	accountID      string
	region         string
}

func newASFFCmd() *cobra.Command {
	opts := &asffOptions{}

	cmd := &cobra.Command{
		Use:   "asff",
		Short: "Export findings as AWS Security Finding Format (ASFF) for Security Hub",
		Long: `Convert assessment findings — atomic and compound chain findings — to
AWS Security Finding Format (ASFF 2018-10-08) for import into AWS
Security Hub (BatchImportFindings) or GRC tools that read Security Hub.

Set the account ID and region of the account that will import the
findings. Every finding gets
  ProductArn   arn:aws:securityhub:<region>:<account>:product/<account>/default
  AwsAccountId <account>
which is what BatchImportFindings requires for findings an account
imports itself. Import into each account separately; each asset's own
ARN is kept in Resources[0].Id. The account ID and region resolve in
this order:
  1. --account-id / --region
  2. AWS_ACCOUNT_ID / AWS_REGION environment variables
  3. the first finding asset ARN that carries them
S3 bucket ARNs carry neither, so S3-only assessments usually need 1 or 2.

Inputs:
  --assessment   stave apply JSON output (required)
  --account-id   12-digit ID of the importing AWS account
  --region       AWS region of the Security Hub to import into (e.g. us-east-1)

Outputs:
  stdout: a JSON array of ASFF findings ([] when there are none).
  stderr: errors.

Exit Codes:
  0   Export complete
  2   Invalid input (unreadable assessment, malformed account/region,
      or account/region not resolvable)`,
		Example: `  stave export asff --assessment findings.json --account-id 123456789012 --region us-east-1
  AWS_ACCOUNT_ID=123456789012 AWS_REGION=us-east-1 stave export asff --assessment findings.json > asff.json`,
		SilenceUsage:  true,
		SilenceErrors: true,
		PreRunE: func(_ *cobra.Command, _ []string) error {
			account, region, err := cmdutil.ResolveASFFIdentity(opts.accountID, opts.region, asffAccountFlag, asffRegionFlag)
			if err != nil {
				return err //nolint:wrapcheck // already a ui.UserError (exit 2).
			}
			opts.accountID, opts.region = account, region
			return nil
		},
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runASFF(cmd.OutOrStdout(), opts)
		},
	}

	cmd.Flags().StringVar(&opts.assessmentPath, "assessment", "", "stave apply JSON output (required)")
	cmd.Flags().StringVar(&opts.accountID, asffAccountFlag, "", "12-digit AWS account ID for the ProductArn (default: $AWS_ACCOUNT_ID, then finding ARNs)")
	cmd.Flags().StringVar(&opts.region, asffRegionFlag, "", "AWS region for the ProductArn (default: $AWS_REGION, then finding ARNs)")
	cliflags.MustMarkRequired(cmd, "assessment")

	return cmd
}

func runASFF(stdout io.Writer, opts *asffOptions) error {
	data, err := fsutil.ReadFileLimited(opts.assessmentPath)
	if err != nil {
		return &ui.UserError{Err: fmt.Errorf("read assessment: %w", err)}
	}
	out, err := stave.ExportASFF(data, stave.ASFFIdentity{AccountID: opts.accountID, Region: opts.region})
	if err != nil {
		if errors.Is(err, stave.ErrMissingASFFIdentity) {
			return cmdutil.ASFFIdentityError(err, asffAccountFlag, asffRegionFlag) //nolint:wrapcheck // already a displayable ui.UserError (exit 2).
		}
		if errors.Is(err, stave.ErrInvalidInput) {
			return &ui.UserError{Err: err}
		}
		return err //nolint:wrapcheck // facade already wrapped; preserve exit code.
	}
	if _, err := stdout.Write(append(out, '\n')); err != nil {
		return fmt.Errorf("write ASFF export: %w", err)
	}
	return nil
}
