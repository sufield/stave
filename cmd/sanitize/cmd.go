// Package sanitize implements the 'stave sanitize' command for
// standalone snapshot sanitization.
package sanitize

import (
	"fmt"
	"log/slog"
	"os"

	"github.com/spf13/cobra"

	"github.com/sufield/stave/cmd/cmdutil"
	"github.com/sufield/stave/cmd/cmdutil/cliflags"
	"github.com/sufield/stave/internal/cli/ui"
	"github.com/sufield/stave/pkg/stave"
)

type options struct {
	Snapshot string
	Rules    string
	KeyFile  string
}

// NewCmd constructs the sanitize command.
func NewCmd() *cobra.Command {
	opts := &options{}

	cmd := &cobra.Command{
		Use:   "sanitize",
		Short: "Sanitize a snapshot for cross-boundary sharing",
		Long: `Replace ARNs, account IDs, and sensitive fields with deterministic
tokens for safe cross-boundary sharing. The sanitized snapshot remains
evaluable by stave apply.

Default sanitization hashes asset IDs and replaces 12-digit account
IDs in property values. Custom rules can be provided via --rules.

Output goes to stdout; redirect to a file as needed.

Inputs:
  --snapshot PATH   Observation snapshot JSON file (required)
  --rules PATH      Custom sanitization rules YAML (optional)
  --key-file PATH   Secret key for the tokens (optional, at least 32 bytes)

Tokens are keyed with a secret, so nobody can confirm a guessed bucket
name or account ID by hashing it. Without --key-file each run uses a new
random key. To sanitize several snapshots of the same environment, for
example the files of one time series, pass the same --key-file to every
run so the same asset gets the same token in each. Keep the key file
private, and do not share it with the sanitized output.

Exit Codes:
  0   Sanitized snapshot written to stdout
  2   Invalid input`,
		Example: `  stave sanitize --snapshot snapshot.json > sanitized.json
  stave sanitize --snapshot snapshot.json --rules rules.yaml > sanitized.json
  head -c 32 /dev/urandom > sanitize.key
  stave sanitize --snapshot 2026-01-01.json --key-file sanitize.key > out/2026-01-01.json
  stave sanitize --snapshot 2026-01-02.json --key-file sanitize.key > out/2026-01-02.json`,
		Annotations:   map[string]string{cmdutil.AnnotationSanitizeAware: "true"},
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return run(cmd, opts)
		},
	}

	cmd.Flags().StringVar(&opts.Snapshot, "snapshot", "", "path to observation snapshot JSON (required)")
	cmd.Flags().StringVar(&opts.Rules, "rules", "", "path to custom sanitization rules YAML")
	cmd.Flags().StringVar(&opts.KeyFile, "key-file", "", "path to a secret token key (at least 32 bytes); reuse it so a series of snapshots gets matching tokens")
	cliflags.MustMarkRequired(cmd, "snapshot")

	return cmd
}

func run(cmd *cobra.Command, opts *options) error {
	// Load + sanitize + marshal live in stave.SanitizeSnapshot so this
	// command depends only on pkg/stave. Input errors (load/read/parse)
	// surface as exit 2 via ui.UserError, preserving the prior messages.
	data, stats, err := stave.SanitizeSnapshot(opts.Snapshot, opts.Rules, opts.KeyFile)
	if err != nil {
		return &ui.UserError{Err: err}
	}

	// Surface the stats so a no-op run (misspelled rule field, empty
	// input) is visible rather than passing silently.
	slog.Debug("sanitize: completed",
		"assets_touched", stats.AssetsTouched,
		"rules_applied", stats.RulesApplied,
		"account_id_hashes", stats.AccountIDHashes)
	// Printed, not logged: warnings are hidden by default, and missing
	// this note makes a series sanitized file by file disagree on every
	// asset's identity (each file gets its own key).
	if opts.KeyFile == "" && !cliflags.GetGlobalFlags(cmd).Quiet {
		fmt.Fprintln(cmd.ErrOrStderr(), "Note: tokens use a random key for this run only. "+
			"When sanitizing several snapshots of one environment, pass the same --key-file to every run, "+
			"so each asset keeps the same token and stave apply can follow it across snapshots.")
	}
	if stats.IsNoOp() {
		slog.Warn("sanitize: no assets matched — input may be empty or rules may be mis-targeted")
	}

	if _, err := os.Stdout.Write(data); err != nil {
		return fmt.Errorf("write output: %w", err)
	}

	return nil
}
