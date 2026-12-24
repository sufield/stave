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

	"github.com/sufield/stave/pkg/stave"
)

// Options selects the inputs and output of a readiness report.
type Options struct {
	ObservationsDir string
	ControlsDir     string // empty: embedded catalog
	ChainsDir       string // empty: embedded chains
	Format          string
}

// Run writes the readiness report for opts to w.
func Run(ctx context.Context, w io.Writer, opts Options) error {
	renderer, err := NewRenderer(opts.Format)
	if err != nil {
		return err
	}

	report, err := stave.Readiness(ctx, stave.ReadinessOptions{
		SnapshotsDir: opts.ObservationsDir,
		ControlsDir:  opts.ControlsDir,
		ChainsDir:    opts.ChainsDir,
	})
	if err != nil {
		return fmt.Errorf("analyze readiness: %w", err)
	}

	if err := renderer.Render(w, *report); err != nil {
		return fmt.Errorf("render readiness: %w", err)
	}
	return nil
}
