package diagnose

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/spf13/cobra"

	"github.com/sufield/stave/cmd/cmdutil"
	"github.com/sufield/stave/cmd/cmdutil/cliflags"
	"github.com/sufield/stave/cmd/cmdutil/compose"
	diagops "github.com/sufield/stave/internal/cli/ops/diagnose"
	"github.com/sufield/stave/internal/cli/ui"
	"github.com/sufield/stave/internal/platform/metadata"
	"github.com/sufield/stave/pkg/stave"
)

// ExplainRequest holds the inputs for the explain workflow.
type ExplainRequest struct {
	ControlID   stave.ControlID
	ControlsDir string
}

// Explainer analyzes a control and explains its predicate structure.
type Explainer struct {
	Finder diagops.ControlFinder
}

// Run executes the explain workflow and returns the result.
// Presentation is handled by the caller.
func (e *Explainer) Run(ctx context.Context, req ExplainRequest) (diagops.ExplainResult, error) {
	if req.ControlID == "" {
		return diagops.ExplainResult{}, &ui.UserError{Err: errors.New("control id cannot be empty")}
	}

	result, err := diagops.ExplainControlWith(ctx, e.Finder, req.ControlID, req.ControlsDir)
	if err != nil {
		return diagops.ExplainResult{}, fmt.Errorf("explain control %s: %w", req.ControlID, err)
	}
	return result, nil
}

// NewExplainerWithFinder creates an Explainer from an initialized repository.
func NewExplainerWithFinder(repo stave.ControlRepository) *Explainer {
	return &Explainer{Finder: &repoFinder{repo: repo}}
}

// WriteExplainResult renders an ExplainResult to the writer in the given format.
func WriteExplainResult(w io.Writer, result diagops.ExplainResult, format cmdutil.OutputFormat) error {
	renderer, err := NewExplainResultRenderer(format)
	if err != nil {
		return err
	}
	if err := renderer.Render(w, result); err != nil {
		return fmt.Errorf("render output: %w", err)
	}
	return nil
}

// repoFinder implements diagops.ControlFinder using an initialized repo.
// The repo is created once in the CLI layer and reused for all lookups.
type repoFinder struct {
	repo stave.ControlRepository
}

func (f *repoFinder) FindByID(ctx context.Context, dir string, id stave.ControlID) (stave.ControlDefinition, error) {
	ctl, err := compose.FindControlByID(ctx, f.repo, dir, id)
	if err != nil {
		return stave.ControlDefinition{}, ui.WithNextCommand(err,
			"stave lint --controls "+dir)
	}
	return ctl, nil
}

// NewControlCmd constructs `stave diagnose control`.
func NewControlCmd() *cobra.Command {
	var (
		controls compose.ControlFlags
		format   string
	)

	cmd := &cobra.Command{
		Use:   "control <control-id>",
		Short: "Explain how a control evaluates and which fields it needs",
		Long: `Control loads a single control and prints:
  - matched field paths used by predicates
  - operator/value expectations
  - a minimal obs.v0.1 snippet you can start from

Without --controls it looks the control up in the built-in catalog.

Exit Codes:
  0    Success
  2    Input error
  4    Internal error` + metadata.OfflineHelpSuffix,
		Example: `  stave diagnose control CTL.S3.PUBLIC.001
  stave diagnose control CTL.S3.PUBLIC.001 --controls controls/s3 --format json`,
		Args:          cobra.ExactArgs(1),
		Annotations:   map[string]string{cmdutil.AnnotationSanitizeAware: "true"},
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			fmtValue, err := compose.ResolveFormatValue(format)
			if err != nil {
				return fmt.Errorf("resolve format: %w", err)
			}

			spec, err := controls.Spec(cmd)
			if err != nil {
				return err //nolint:wrapcheck // names the flag and carries the fix (exit 2).
			}
			repo := spec.Repository(nil)

			ctlID, err := diagops.ParseControlID(args[0])
			if err != nil {
				return fmt.Errorf("invalid control ID %q: %w", args[0], err)
			}

			explainer := &Explainer{Finder: &repoFinder{repo: repo}}
			result, err := explainer.Run(cmd.Context(), ExplainRequest{
				ControlID:   ctlID,
				ControlsDir: spec.String(),
			})
			if err != nil {
				return err
			}
			return WriteExplainResult(cmd.OutOrStdout(), result, fmtValue)
		},
	}

	controls.Register(cmd, true)
	cmd.Flags().StringVarP(&format, "format", "f", "text", "Output format: text or json")
	cliflags.MustComplete(cmd, "format", cliflags.FormatsTextJSON...)

	return cmd
}
