// Package exempt implements the 'stave exempt' command group for managing
// risk acceptances (acknowledgments, exceptions, exemptions).
package exempt

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/sufield/stave/cmd/cmdutil"
	"github.com/sufield/stave/cmd/cmdutil/cliflags"
	"github.com/sufield/stave/cmd/cmdutil/compose"
	exemptops "github.com/sufield/stave/internal/cli/ops/exempt"
	"github.com/sufield/stave/internal/cli/ui"
	"github.com/sufield/stave/pkg/stave"
)

const defaultFile = "./stave-acknowledgments.yaml"

// checkNamedFile refuses a --file that doesn't exist. Without --file, a missing
// default file only means that nothing is accepted yet.
func checkNamedFile(cmd *cobra.Command, file string) error {
	if !cmd.Flags().Changed("file") {
		return nil
	}
	if _, err := os.Stat(file); err != nil {
		return ui.FileError("read acceptance file", file, err)
	}
	return nil
}

// NewCmd constructs the exempt command group.
func NewCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "exempt",
		Short: "Manage risk acceptances (acknowledgments, exceptions, exemptions)",
		Long: `CRUD interface for managing formal risk acceptance records.

Subcommands:
  acknowledge   Add a formal risk acceptance
  except        Add an operational suppression
  exempt        Add a scope exclusion
  list          List all active entries
  remove        Mark an acknowledgment as revoked

Commands that change the same file at the same time wait for each other, with
the lock file <file>.lock. When a command was interrupted and its lock file
stays, the next one stops with exit 2 and names the file to delete.

The audit commands (history, upcoming, export, suggest) are in stave-grc.`,
		Args: cobra.NoArgs,
	}

	cmd.AddCommand(newAcknowledgeCmd())
	cmd.AddCommand(newExceptCmd())
	cmd.AddCommand(newExemptSubCmd())
	cmd.AddCommand(newListCmd())
	cmd.AddCommand(newRemoveCmd())

	return cmd
}

// --- acknowledge ---

type acknowledgeOptions struct {
	ControlID     string
	AssetID       string
	Reason        string
	Approver      string
	Expires       string
	Compensating  string
	ReviewCadence string
	Controls      compose.ControlFlags
	File          string
}

func newAcknowledgeCmd() *cobra.Command {
	opts := acknowledgeOptions{File: defaultFile}

	cmd := &cobra.Command{
		Use:         "acknowledge",
		Annotations: map[string]string{cmdutil.AnnotationWritesFile: "true"},
		Short:       "Add a formal risk acceptance",
		Long: `Add a formal risk acceptance (acknowledgment) for a specific finding.
Requires approver identity, rationale, and expiry date.
The entry is written to the acceptance YAML file with a full audit trail.

Exit Codes:
  0   Acknowledgment added
  2   Invalid input
  4   Internal error`,
		Example: `  stave exempt acknowledge \
    --control-id CTL.S3.PUBLIC.001 \
    --asset-id arn:aws:s3:::legacy-bucket \
    --reason "Temporary public access during migration" \
    --approver "jane.doe@example.com (CISO)" \
    --expires 2026-09-01`,
		SilenceUsage:  true,
		SilenceErrors: true,
		Args:          cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			controls, err := opts.Controls.Spec(cmd)
			if err != nil {
				return err //nolint:wrapcheck // names the flag and the folder.
			}
			if err := exemptops.AddAcknowledgment(opts.File, cliflags.GetGlobalFlags(cmd).AllowSymlinkOut, exemptops.AcknowledgmentInput{
				ControlID:     stave.ControlID(opts.ControlID),
				AssetID:       opts.AssetID,
				Reason:        opts.Reason,
				Approver:      opts.Approver,
				Expires:       opts.Expires,
				Compensating:  opts.Compensating,
				ReviewCadence: opts.ReviewCadence,
				Controls:      controls,
			}); err != nil {
				return err //nolint:wrapcheck // says what failed and has its exit code.
			}
			if _, err := fmt.Fprintf(cmd.OutOrStdout(), "Acknowledged: %s@%s (expires %s)\n", opts.ControlID, opts.AssetID, opts.Expires); err != nil {
				return fmt.Errorf("write output: %w", err)
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&opts.ControlID, "control-id", "", "control ID (required)")
	cmd.Flags().StringVar(&opts.AssetID, "asset-id", "", "asset ARN or ID (required)")
	cmd.Flags().StringVar(&opts.Reason, "reason", "", "rationale for accepting this risk (required)")
	cmd.Flags().StringVar(&opts.Approver, "approver", "", "identity of approving authority (required)")
	cmd.Flags().StringVar(&opts.Expires, "expires", "", "expiry date YYYY-MM-DD (required)")
	cmd.Flags().StringVar(&opts.Compensating, "compensating", "", "comma-separated compensating control IDs")
	cmd.Flags().StringVar(&opts.ReviewCadence, "review-cadence", "", "review cadence (annual, quarterly, monthly, or duration like 90d)")
	opts.Controls.Register(cmd, false)
	cmd.Flags().StringVar(&opts.File, "file", opts.File, "path to acceptance file")

	cliflags.MustMarkRequired(cmd, "control-id")
	cliflags.MustMarkRequired(cmd, "asset-id")
	cliflags.MustMarkRequired(cmd, "reason")
	cliflags.MustMarkRequired(cmd, "approver")
	cliflags.MustMarkRequired(cmd, "expires")

	return cmd
}

// --- except ---

type exceptOptions struct {
	ControlID string
	AssetID   string
	Expires   string
	Reason    string
	Controls  compose.ControlFlags
	File      string
}

func newExceptCmd() *cobra.Command {
	opts := exceptOptions{File: defaultFile}

	cmd := &cobra.Command{
		Use:         "except",
		Annotations: map[string]string{cmdutil.AnnotationWritesFile: "true"},
		Short:       "Add an operational suppression",
		Long: `Add an operational suppression (exception) for a specific control and asset pair.

Exit Codes:
  0   Exception added
  2   Invalid input
  4   Internal error`,
		Example:       `  stave exempt except --control-id CTL.IAM.CONSOLE.MFA.001 --asset-id arn:aws:iam::123:user/svc`,
		SilenceUsage:  true,
		SilenceErrors: true,
		Args:          cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			controls, err := opts.Controls.Spec(cmd)
			if err != nil {
				return err //nolint:wrapcheck // names the flag and the folder.
			}
			return exemptops.AddException(opts.File, cliflags.GetGlobalFlags(cmd).AllowSymlinkOut, exemptops.ExceptionInput{ //nolint:wrapcheck // says what failed and has its exit code.
				ControlID: stave.ControlID(opts.ControlID),
				AssetID:   opts.AssetID,
				Expires:   opts.Expires,
				Reason:    opts.Reason,

				Controls: controls,
			})
		},
	}

	cmd.Flags().StringVar(&opts.ControlID, "control-id", "", "control ID (required)")
	cmd.Flags().StringVar(&opts.AssetID, "asset-id", "", "asset ARN or ID (required)")
	cmd.Flags().StringVar(&opts.Expires, "expires", "", "expiry date YYYY-MM-DD")
	cmd.Flags().StringVar(&opts.Reason, "reason", "", "reason for exception")
	opts.Controls.Register(cmd, false)
	cmd.Flags().StringVar(&opts.File, "file", opts.File, "path to acceptance file")

	cliflags.MustMarkRequired(cmd, "control-id")
	cliflags.MustMarkRequired(cmd, "asset-id")

	return cmd
}

// --- asset (exemption) ---

type assetOptions struct {
	Pattern string
	Reason  string
	File    string
}

func newExemptSubCmd() *cobra.Command {
	opts := assetOptions{File: defaultFile}

	cmd := &cobra.Command{
		Use:         "asset",
		Annotations: map[string]string{cmdutil.AnnotationWritesFile: "true"},
		Short:       "Add a scope exclusion (exemption)",
		Long: `Add a scope exclusion (exemption) for an asset or asset pattern.
Exempted assets are excluded from all control evaluation.

Exit Codes:
  0   Exemption added
  2   Invalid input
  4   Internal error`,
		Example:       `  stave exempt asset --pattern "arn:aws:s3:::sandbox-*" --reason "sandbox"`,
		SilenceUsage:  true,
		SilenceErrors: true,
		Args:          cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return exemptops.AddAssetExemption(opts.File, cliflags.GetGlobalFlags(cmd).AllowSymlinkOut, opts.Pattern, opts.Reason) //nolint:wrapcheck // says what failed and has its exit code.
		},
	}

	cmd.Flags().StringVar(&opts.Pattern, "pattern", "", "asset ID or glob pattern (required)")
	cmd.Flags().StringVar(&opts.Reason, "reason", "", "reason for exemption")
	cmd.Flags().StringVar(&opts.File, "file", opts.File, "path to acceptance file")

	cliflags.MustMarkRequired(cmd, "pattern")

	return cmd
}

// --- list ---

type listOptions struct {
	File        string
	Format      string
	ListType    string
	ShowExpired bool
}

func newListCmd() *cobra.Command {
	opts := listOptions{File: defaultFile, Format: "table", ListType: "all"}

	cmd := &cobra.Command{
		Use:   "list",
		Short: "List all active risk acceptances",
		Long: `List all active risk acceptances including acknowledgments, exceptions, and exemptions.

Exit Codes:
  0   List produced
  2   Invalid input
  4   Internal error`,
		Example:       "  stave exempt list\n  stave exempt list --format json --expired",
		SilenceUsage:  true,
		SilenceErrors: true,
		Args:          cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := checkNamedFile(cmd, opts.File); err != nil {
				return err
			}
			out, err := exemptops.ListAcceptances(opts.File, opts.Format, opts.ListType, opts.ShowExpired)
			if err != nil {
				return err //nolint:wrapcheck // facade already wrapped; preserve exit codes.
			}
			_, werr := cmd.OutOrStdout().Write(out)
			return werr
		},
	}

	cmd.Flags().StringVar(&opts.File, "file", opts.File, "path to acceptance file")
	cmd.Flags().StringVarP(&opts.Format, "format", "f", opts.Format, "output format: table (or text) | json")
	cliflags.MustComplete(cmd, "format", "table", "text", "json")
	cmd.Flags().StringVar(&opts.ListType, "type", opts.ListType, "filter by type: acknowledgment | exception | exemption | all")
	cliflags.MustComplete(cmd, "type", "acknowledgment", "exception", "exemption", "all")
	cmd.Flags().BoolVar(&opts.ShowExpired, "expired", false, "include expired/revoked entries")

	return cmd
}

// --- remove ---

type removeOptions struct {
	ID   string
	File string
}

func newRemoveCmd() *cobra.Command {
	opts := removeOptions{File: defaultFile}

	cmd := &cobra.Command{
		Use:         "remove",
		Annotations: map[string]string{cmdutil.AnnotationWritesFile: "true"},
		Short:       "Mark an acknowledgment as revoked",
		Long: `Mark an acknowledgment as revoked. The entry is preserved with audit trail — not deleted.

Exit Codes:
  0   Entry revoked
  2   Invalid input
  4   Internal error`,
		Example:       `  stave exempt remove --id "CTL.S3.PUBLIC.001@arn:aws:s3:::bucket"`,
		SilenceUsage:  true,
		SilenceErrors: true,
		Args:          cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := checkNamedFile(cmd, opts.File); err != nil {
				return err
			}
			if err := exemptops.RemoveAcceptance(opts.File, cliflags.GetGlobalFlags(cmd).AllowSymlinkOut, opts.ID); err != nil {
				return err //nolint:wrapcheck // facade already wrapped; preserve exit codes.
			}
			if _, err := fmt.Fprintf(cmd.OutOrStdout(), "Revoked: %s\n", opts.ID); err != nil {
				return fmt.Errorf("write output: %w", err)
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&opts.ID, "id", "", "acknowledgment ID (control_id@asset_id)")
	cmd.Flags().StringVar(&opts.File, "file", opts.File, "path to acceptance file")

	cliflags.MustMarkRequired(cmd, "id")

	return cmd
}
