package diagnose

import (
	"errors"
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/sufield/stave/cmd/cmdutil"
	"github.com/sufield/stave/cmd/cmdutil/cliflags"
	"github.com/sufield/stave/cmd/cmdutil/compose"
	diagops "github.com/sufield/stave/internal/cli/ops/diagnose"
	"github.com/sufield/stave/internal/platform/metadata"
)

// NewFindingCmd constructs the diagnose finding subcommand for single-finding deep dives.
func NewFindingCmd(newObsRepo compose.ObsRepoFactory) *cobra.Command {
	var (
		controls        compose.ControlFlags
		spec            compose.ControlSpec
		observationsDir string
		previousOutput  string
		maxUnsafe       string
		evalTimeRaw     string
		format          string
		template        string
		controlID       string
		assetID         string
		// Flag-explicitness bits captured in PreRunE so RunE
		// (and PrepareEvaluationContext) stay off cobra.
		obsChanged    bool
		formatChanged bool
	)

	cmd := &cobra.Command{
		Use:   "finding",
		Short: "Deep-dive analysis of a single finding",
		Long: `Finding generates a detailed root-cause analysis for a specific control/asset
violation. It shows control metadata, predicate evaluation trace, evidence,
remediation guidance, and next steps.

Inputs:
  --control-id     Control ID to inspect (required)
  --asset-id       Asset ID to inspect (required)
  --controls       Directory containing YAML control definitions
  --observations   Directory containing JSON observation snapshots
  --previous-output  Optional path to existing apply output JSON

Outputs:
  stdout           Finding detail (text or JSON with --format json)

Exit Codes:
  0   - Finding detail rendered successfully
  2   - Invalid input or error
  3   - Violation confirmed

Examples:
  # Deep dive into a specific finding
  stave diagnose finding \
    --control-id CTL.S3.PUBLIC.001 \
    --asset-id res:aws:s3:bucket:my-bucket \
    --controls ./controls --observations ./obs

  # Using existing evaluation output
  stave diagnose finding \
    --control-id CTL.S3.PUBLIC.001 \
    --asset-id res:aws:s3:bucket:my-bucket \
    --previous-output output/evaluation.json \
    --controls ./controls --observations ./obs

  # JSON output for scripting
  stave diagnose finding \
    --control-id CTL.S3.PUBLIC.001 \
    --asset-id res:aws:s3:bucket:my-bucket \
    --controls ./controls --observations ./obs \
    --format json` + metadata.OfflineHelpSuffix,
		Example: `  stave diagnose finding --control-id CTL.S3.PUBLIC.001 --asset-id my-bucket \
    --controls ./controls --observations ./obs`,
		Args:          cobra.NoArgs,
		Annotations:   map[string]string{cmdutil.AnnotationSanitizeAware: "true"},
		SilenceUsage:  true,
		SilenceErrors: true,
		PreRunE: func(cmd *cobra.Command, _ []string) error {
			if strings.TrimSpace(controlID) == "" || strings.TrimSpace(assetID) == "" {
				return errors.New("both --control-id and --asset-id are required")
			}
			maxUnsafe = cliflags.ResolveMaxUnsafeEnv(cmd, maxUnsafe)
			var err error
			if spec, err = controls.Spec(cmd); err != nil {
				return err //nolint:wrapcheck // names the flag and carries the fix (exit 2).
			}
			obsChanged = cmd.Flags().Changed("observations")
			formatChanged = cmd.Flags().Changed("format")
			return nil
		},
		RunE: func(cmd *cobra.Command, _ []string) error {
			flags := cliflags.GetGlobalFlags(cmd)
			sanitizer := flags.GetSanitizer()

			ec, err := compose.PrepareEvaluationContext(compose.EvalContextRequest{
				ObservationsDir:   observationsDir,
				ObsChanged:        obsChanged,
				MaxUnsafeDuration: maxUnsafe,
				EvalTimeRaw:       evalTimeRaw,
				Format:            format,
				FormatChanged:     formatChanged,
			})
			if err != nil {
				return fmt.Errorf("prepare evaluation context: %w", err)
			}

			obsRepo, err := newObsRepo()
			if err != nil {
				return fmt.Errorf("create observation loader: %w", err)
			}
			ctlRepo := spec.Repository(cmd.ErrOrStderr())

			cfg := Config{
				Controls:          spec,
				ObservationsDir:   ec.ObservationsDir,
				PreviousOutput:    previousOutput,
				MaxUnsafeDuration: ec.MaxUnsafe,
				Format:            ec.Format,
				Quiet:             flags.Quiet,
				Template:          template,
				ControlID:         strings.TrimSpace(controlID),
				AssetID:           strings.TrimSpace(assetID),
				Stdout:            cmd.OutOrStdout(),
				Stderr:            cmd.ErrOrStderr(),
				Stdin:             cmd.InOrStdin(),
				Clock:             ec.Clock,
				Sanitizer:         sanitizer,
				SanitizeIDs:       flags.Sanitize,
			}

			runner := NewRunner(diagops.NameAssets(obsRepo, sanitizer), ctlRepo, cfg.Clock)
			return runner.runDetailMode(cmd.Context(), cfg)
		},
	}

	f := cmd.Flags()
	f.StringVar(&controlID, "control-id", "", "Control ID to inspect (required)")
	f.StringVar(&assetID, "asset-id", "", "Asset ID to inspect (required)")
	controls.Register(cmd, true)
	f.StringVarP(&observationsDir, "observations", "o", "observations", "Path to observation snapshots directory")
	f.StringVarP(&previousOutput, "previous-output", "p", "", "Path to existing apply output JSON")
	f.StringVar(&maxUnsafe, "max-unsafe", "", cliflags.WithDynamicDefaultHelp("Maximum allowed unsafe duration"))
	f.StringVar(&evalTimeRaw, "eval-time", "", "Evaluation reference timestamp (RFC3339). Durations and temporal risk are measured against this time. Defaults to wall clock.")
	f.StringVarP(&format, "format", "f", "text", "Output format: text or json")
	f.StringVar(&template, "template", "", "Template string for custom output formatting")
	_ = cmd.MarkFlagRequired("control-id")
	_ = cmd.MarkFlagRequired("asset-id")
	_ = cmd.RegisterFlagCompletionFunc("format", cliflags.CompleteFixed(cliflags.FormatsTextJSON...))

	return cmd
}
