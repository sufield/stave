package diagnose

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/sufield/stave/cmd/cmdutil"
	"github.com/sufield/stave/cmd/cmdutil/cliflags"
	"github.com/sufield/stave/cmd/cmdutil/compose"
	diagops "github.com/sufield/stave/internal/cli/ops/diagnose"
	"github.com/sufield/stave/internal/cli/ui"
	"github.com/sufield/stave/internal/platform/fsutil"
	"github.com/sufield/stave/internal/platform/metadata"
	"github.com/sufield/stave/pkg/stave"
)

// NewTraceCmd constructs the trace command.
func NewTraceCmd(newSnapshotRepo compose.SnapshotRepoFactory) *cobra.Command {
	var (
		controlID   string
		controls    compose.ControlFlags
		observation string
		assetID     string
		format      string
	)

	cmd := &cobra.Command{
		Use:   "trace",
		Short: "Trace predicate evaluation for a single control against a single asset",
		Long: `Trace walks a control's unsafe_predicate clause by clause against a
single asset and prints a detailed evaluation log — field value,
operator, comparison value, and PASS/FAIL — for every clause.

Use this when you get unexpected evaluation results and want to
understand exactly why a control did or did not match.

Examples:
  stave diagnose trace --control CTL.S3.PUBLIC.001 \
    --observation observations/2026-01-11T000000Z.json \
    --asset-id res:aws:s3:bucket:public-bucket

  stave diagnose trace --control CTL.S3.ENCRYPT.001 \
    --observation observations/2026-01-11T000000Z.json \
    --asset-id res:aws:s3:bucket:public-bucket \
    --format json

Exit Codes:
  0    Success
  2    Input error
  4    Internal error` + metadata.OfflineHelpSuffix,
		Example:       `  stave diagnose trace --controls controls/s3 --observation observations/snap.json --control CTL.S3.PUBLIC.001 --asset-id my-bucket`,
		Annotations:   map[string]string{cmdutil.AnnotationSanitizeAware: "true"},
		SilenceUsage:  true,
		SilenceErrors: true,
		Args:          cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			fmtValue, fmtErr := compose.ResolveFormatValue(format)
			if fmtErr != nil {
				return fmt.Errorf("resolve format: %w", fmtErr)
			}

			ctx := cmd.Context()
			spec, err := controls.Spec(cmd)
			if err != nil {
				return err //nolint:wrapcheck // names the flag and carries the fix (exit 2).
			}
			cleanObsPath := fsutil.CleanUserPath(strings.TrimSpace(observation))
			ctlID, err := diagops.ParseControlID(strings.TrimSpace(controlID))
			if err != nil {
				return fmt.Errorf("invalid control ID %q: %w", controlID, err)
			}

			// Load control via factory
			control, err := loadTraceControl(ctx, spec, ctlID)
			if err != nil {
				return err
			}

			// Load snapshot via factory
			snapshot, err := loadTraceSnapshot(ctx, newSnapshotRepo, cleanObsPath)
			if err != nil {
				return err
			}

			gf := cliflags.GetGlobalFlags(cmd)
			result, err := diagops.TracePredicate(&control, snapshot, strings.TrimSpace(assetID), cleanObsPath, gf.GetSanitizer())
			if err != nil {
				return fmt.Errorf("trace predicate: %w", err)
			}

			w := cmd.OutOrStdout()
			renderer, err := NewTraceRenderer(fmtValue)
			if err != nil {
				return err
			}
			return renderer.Render(w, result)
		},
	}

	cmd.Flags().StringVar(&controlID, "control", "", "Control ID to trace (required)")
	controls.Register(cmd, true)
	cmd.Flags().StringVar(&observation, "observation", "", "Path to single observation JSON file (required)")
	cmd.Flags().StringVar(&assetID, "asset-id", "", "Asset ID to trace against (required)")
	cmd.Flags().StringVarP(&format, "format", "f", "text", "Output format: text or json")

	cliflags.MustMarkRequired(cmd, "control")
	cliflags.MustMarkRequired(cmd, "observation")
	cliflags.MustMarkRequired(cmd, "asset-id")

	cliflags.MustComplete(cmd, "format", cliflags.FormatsTextJSON...)

	return cmd
}

// loadTraceControl loads a specific control by ID via factory.
func loadTraceControl(ctx context.Context, spec compose.ControlSpec, id stave.ControlID) (stave.ControlDefinition, error) {
	ctl, err := compose.FindControlByID(ctx, spec.Repository(nil), spec.String(), id)
	if err != nil {
		return stave.ControlDefinition{}, ui.WithNextCommand(err,
			fmt.Sprintf("stave diagnose control --controls %s <control-id>", spec))
	}
	return ctl, nil
}

// loadTraceSnapshot loads a single snapshot file via factory.
func loadTraceSnapshot(ctx context.Context, newSnapshotRepo compose.SnapshotRepoFactory, path string) (*diagops.ObservationSnapshot, error) {
	obsLoader, err := newSnapshotRepo()
	if err != nil {
		return nil, fmt.Errorf("create observation loader: %w", err)
	}
	// #nosec G304 -- path is an explicit CLI-provided local file path.
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open observation file: %w", err)
	}
	// Close errors on a read-only file mostly indicate filesystem
	// instability (lazy unmount, EIO). Log at Debug so they surface
	// in verbose runs without obscuring the load result.
	defer func() {
		if closeErr := f.Close(); closeErr != nil {
			slog.Debug("close observation file", "path", path, "error", closeErr)
		}
	}()

	snapshot, err := obsLoader.LoadSnapshotFromReader(ctx, f, path)
	if err != nil {
		return nil, fmt.Errorf("load observation: %w", err)
	}
	return &snapshot, nil
}
