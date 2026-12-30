package pack

import (
	"context"
	"fmt"
	"io"

	"github.com/sufield/stave/cmd/cmdutil/compose"

	applyops "github.com/sufield/stave/internal/cli/ops/apply"
	"github.com/sufield/stave/internal/cli/ui"
)

// List writes the available packs and the controls each resolves to in spec.
func List(ctx context.Context, w io.Writer, spec compose.ControlSpec, format string) error {
	r, err := NewRenderer(format)
	if err != nil {
		return &ui.UserError{Err: err}
	}
	sums, err := applyops.CatalogControlSummaries(ctx, spec)
	if err != nil {
		return fmt.Errorf("load control catalog: %w", err)
	}
	packs, err := applyops.ListPacks(sums)
	if err != nil {
		return fmt.Errorf("list packs: %w", err)
	}
	if err := r.Render(w, packs); err != nil {
		return fmt.Errorf("render pack list: %w", err)
	}
	return nil
}
