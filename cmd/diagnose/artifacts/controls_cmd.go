package artifacts

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/sufield/stave/cmd/cmdutil/cliflags"
	"github.com/sufield/stave/cmd/cmdutil/compose"
	"github.com/sufield/stave/internal/cli/ui"
	"github.com/sufield/stave/internal/platform/metadata"
	"github.com/sufield/stave/internal/util/jsonutil"
	"github.com/sufield/stave/pkg/stave"
)

// NewControlsCmd constructs the controls command tree with closure-scoped flags.
func NewControlsCmd(newCtlRepo compose.CtlRepoFactory) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "controls",
		Short: "Work with control definitions",
		Long: `Controls groups commands for discovering and understanding control
definitions used by Stave.` + metadata.OfflineHelpSuffix,
		Example: `  stave controls list --controls ./controls
  stave explain CTL.S3.PUBLIC.001 --controls ./controls`,
		Args: cobra.NoArgs,
	}

	newCtlRepo = BuiltinWhenNoDir(newCtlRepo)
	cmd.AddCommand(newControlsListCmd(newCtlRepo))
	cmd.AddCommand(newControlsAliasesCmd())
	cmd.AddCommand(newControlsAliasExplainCmd())
	cmd.AddCommand(newControlsSearchCmd())
	cmd.AddCommand(newControlsQualityCmd(newCtlRepo))

	return cmd
}

func newControlsListCmd(newCtlRepo compose.CtlRepoFactory) *cobra.Command {
	cfg := stave.ControlListRequest{}
	var filterPatterns []string

	cmd := &cobra.Command{
		Use:   "list",
		Short: "List control IDs and names",
		Long: `List loads controls and prints concise metadata. Without --controls it
lists the built-in catalog.

Exit Codes:
  0    Success
  2    Input error
  4    Internal error` + metadata.OfflineHelpSuffix,
		Example: `  stave controls list --format json
  stave controls list --controls controls/s3 --format json
  stave controls list --filter aws/s3/severity:high+`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			stdout := cmd.OutOrStdout()
			if cfg.IncludePacks {
				return runListPacks(stdout, cfg)
			}
			if cfg.PolicySource == "" {
				cfg.IncludeBuiltIn = true
			}
			var repo stave.ControlRepository
			if !cfg.IncludeBuiltIn {
				r, err := newCtlRepo()
				if err != nil {
					return fmt.Errorf("create control loader: %w", err)
				}
				repo = r
			}
			return stave.ListControls(cmd.Context(), stdout, cfg, filterPatterns, repo)
		},
		SilenceUsage:  true,
		SilenceErrors: true,
	}

	cmd.Flags().StringVarP(&cfg.PolicySource, "controls", "i", cliflags.DefaultControlsDir, "Path to control definitions directory (default: the built-in catalog)")
	cmd.Flags().StringVarP(&cfg.Fields, "columns", "c", "id,name,type", "Comma-separated columns: id,name,type,risk,domain")
	cmd.Flags().StringVarP(&cfg.OrderBy, "sort", "s", "id", "Sort column: id,name,type,risk,domain")
	cmd.Flags().StringVarP(&cfg.OutputFormat, "format", "f", "text", "Output format: text, json, csv")
	cmd.Flags().BoolVar(&cfg.HideHeaders, "no-headers", false, "Hide headers for table/csv output")
	cmd.Flags().BoolVar(&cfg.IncludePacks, "packs", false, "List built-in control packs instead of controls")
	cmd.Flags().StringSliceVar(&filterPatterns, "filter", nil, "Filter controls by selector (e.g. aws/s3/severity:high+)")

	return cmd
}

func runListPacks(w io.Writer, cfg stave.ControlListRequest) error {
	items, err := stave.ListControlPacks()
	if err != nil {
		return err //nolint:wrapcheck // facade already wraps with context
	}

	if err := NewPacksRenderer(cfg.OutputFormat).Render(w, items); err != nil {
		return fmt.Errorf("render packs output: %w", err)
	}
	return nil
}

func newControlsAliasesCmd() *cobra.Command {
	var category string
	cmd := &cobra.Command{
		Use:   "aliases",
		Short: "List built-in semantic predicate aliases",
		Long: `List all built-in semantic predicate aliases that can be used in
control definitions via the unsafe_predicate_alias field. Optionally
filter by category.

Exit Codes:
  0    Success
  4    Internal error`,
		Example: `  stave controls aliases
  stave controls aliases --category Encryption`,
		SilenceUsage:  true,
		SilenceErrors: true,
		Args:          cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return renderAliasNames(cmd.OutOrStdout(), stave.PredicateAliasNames(category))
		},
	}
	cmd.Flags().StringVar(&category, "category", "", "Filter by category (e.g. Encryption, Logging)")
	return cmd
}

// renderAliasNames writes one alias name per line.
func renderAliasNames(w io.Writer, names []string) error {
	for _, name := range names {
		if _, err := fmt.Fprintln(w, name); err != nil {
			return err
		}
	}
	return nil
}

func newControlsAliasExplainCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "alias-explain <alias>",
		Short: "Show expanded predicate for an alias",
		Long: `Show the full predicate tree that a semantic alias expands to.
Use this to understand what an alias checks before using it in
a custom control definition.

Exit Codes:
  0    Success
  2    Unknown alias name
  4    Internal error`,
		Example: `  stave controls alias-explain s3.public_read
  stave controls alias-explain s3.encrypted_kms`,
		SilenceUsage:  true,
		SilenceErrors: true,
		Args:          cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			expanded, err := stave.ResolvePredicateAlias(strings.TrimSpace(args[0]))
			if err != nil {
				return fmt.Errorf("resolve alias %q: %w", args[0], err)
			}
			if werr := jsonutil.WriteIndented(cmd.OutOrStdout(), map[string]any{
				"alias":    args[0],
				"expanded": expanded,
			}); werr != nil {
				return fmt.Errorf("write alias JSON: %w", werr)
			}
			return nil
		},
	}
}

func newControlsSearchCmd() *cobra.Command {
	var query, domain, severity, attackStage, format string

	cmd := &cobra.Command{
		Use:   "search",
		Short: "Search the built-in control catalog",
		Long: `Search controls by keyword, domain, severity, or attack stage.

Exit Codes:
  0    Success
  4    Internal error` + metadata.OfflineHelpSuffix,
		Example: `  stave controls search --query encryption
  stave controls search --domain s3 --severity critical
  stave controls search --query bucket --format json`,
		Args:          cobra.NoArgs,
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			controls, err := stave.BuiltinControls()
			if err != nil {
				return err //nolint:wrapcheck // facade already wraps with context
			}

			var sevFilter stave.ControlSeverity
			if severity != "" {
				var err2 error
				sevFilter, err2 = stave.ParseControlSeverity(severity)
				if err2 != nil {
					return &ui.UserError{Err: fmt.Errorf("invalid severity %q: %w", severity, err2)}
				}
			}

			results := stave.SearchControls(controls, stave.ControlSearchFilter{
				Query:       stave.ControlSearchQuery(query),
				Domain:      stave.AssetType(domain),
				Severity:    sevFilter,
				AttackStage: stave.AttackStage(attackStage),
			})

			renderer, err := NewControlsRenderer(format)
			if err != nil {
				return &ui.UserError{Err: err}
			}
			return renderer.Render(cmd.OutOrStdout(), results)
		},
	}

	cmd.Flags().StringVar(&query, "query", "", "Search keywords (matches ID, name, description)")
	cmd.Flags().StringVar(&domain, "domain", "", "Filter by domain (e.g. s3, iam)")
	cmd.Flags().StringVar(&severity, "severity", "", "Filter by severity (critical, high, medium, low)")
	cmd.Flags().StringVar(&attackStage, "attack-stage", "", "Filter by ATT&CK stage")
	cmd.Flags().StringVarP(&format, "format", "f", "text", "Output format: text or json")

	return cmd
}

// writeSearchTable writes catalog-search results as the default
// human-readable table. Takes an io.Writer so the caller owns the
// cobra boundary; this function stays off the cobra import graph.
func writeSearchTable(w io.Writer, results []stave.ControlSearchResult) error {
	if len(results) == 0 {
		_, err := fmt.Fprintln(w, "No matching controls found.")
		return err
	}
	for _, r := range results {
		if _, err := fmt.Fprintf(w, "%-30s %-8s %s\n", r.ControlID, r.Severity, r.Name); err != nil {
			return err
		}
	}
	return nil
}

// builtinWhenNoDir wraps a control repository factory so that an empty
// --controls directory loads the embedded built-in catalog instead of
// failing on the current directory.
// BuiltinWhenNoDir wraps a control-repository factory so that an empty
// --controls loads the built-in catalog instead of the working directory.
func BuiltinWhenNoDir(newCtlRepo compose.CtlRepoFactory) compose.CtlRepoFactory {
	return func() (stave.ControlRepository, error) {
		repo, err := newCtlRepo()
		if err != nil {
			return nil, err
		}
		return builtinOrDir{dir: repo}, nil
	}
}

type builtinOrDir struct {
	dir stave.ControlRepository
}

func (r builtinOrDir) LoadControls(ctx context.Context, dir string) ([]stave.ControlDefinition, error) {
	if dir != "" {
		if info, err := os.Stat(dir); err != nil || !info.IsDir() {
			return nil, &stave.FixableError{
				Err:    fmt.Errorf("--controls %s is not a directory", dir),
				Fix:    "Pass an existing control directory to --controls, or leave --controls out to use the built-in catalog.",
				Reason: "Stave reads control YAML files from that directory, and there is no directory at that path.",
			}
		}
		controls, err := r.dir.LoadControls(ctx, dir)
		if err != nil {
			return nil, fmt.Errorf("load controls from %s: %w", dir, err)
		}
		return controls, nil
	}
	controls, err := stave.BuiltinControls()
	if err != nil {
		return nil, err //nolint:wrapcheck // facade already wraps with context
	}
	return controls, nil
}
