// Package readiness renders `stave plan --observations`:
// a pre-evaluation report describing what Stave's catalog CAN'T
// detect against a given observation snapshot due to missing
// collector domains. Distinct from `stave lint`,
// which checks input schema validity; readiness measures
// catalog effectiveness against the observed asset surface.
//
// It is a thin shell over [stave.Readiness]: one library call and
// output formatting.
package readiness

import (
	"context"
	"fmt"
	"io"

	"github.com/sufield/stave/cmd/cmdutil/compose"

	"github.com/sufield/stave/pkg/stave"
)

// Options selects the inputs and output of a readiness report.
type Options struct {
	ObservationsDir string
	Controls        compose.ControlSpec
	ChainsDir       string // empty: embedded chains
	Format          string
}

// Run writes the readiness report for opts to w.
func Run(ctx context.Context, w io.Writer, opts Options) error {
	renderer, err := NewRenderer(opts.Format)
	if err != nil {
		return err
	}

	controls, err := opts.Controls.Load(ctx, nil)
	if err != nil {
		return err //nolint:wrapcheck // controlset errors carry the fix
	}
	report, err := stave.Readiness(ctx, stave.ReadinessOptions{
		SnapshotsDir: opts.ObservationsDir,
		Controls:     controls,
		ChainsDir:    opts.ChainsDir,
	})
	if err != nil {
		return err //nolint:wrapcheck // names the folder.
	}

	if err := renderer.Render(w, *report); err != nil {
		return fmt.Errorf("render readiness: %w", err)
	}
	return nil
}
