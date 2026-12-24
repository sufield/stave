package pack

import (
	"context"
	"fmt"
	"io"

	applyops "github.com/sufield/stave/internal/cli/ops/apply"
	"github.com/sufield/stave/internal/cli/ui"
	"github.com/sufield/stave/pkg/stave/pack"
)

// catalogMeta loads the active catalog as pack.ControlMeta for resolution.
func catalogMeta(ctx context.Context, controlsDir string, builtin bool) ([]pack.ControlMeta, error) {
	sums, err := applyops.CatalogControlSummaries(ctx, controlsDir, builtin)
	if err != nil {
		return nil, fmt.Errorf("load control catalog: %w", err)
	}
	metas := make([]pack.ControlMeta, len(sums))
	for i, s := range sums {
		metas[i] = pack.ControlMeta{ID: s.ID, Severity: s.Severity}
	}
	return metas, nil
}

// listLine is one row of `pack list`.
type listLine struct {
	Name     string   `json:"name"`
	Title    string   `json:"title"`
	Controls []string `json:"controls"`
}

// List writes the available packs and the controls each resolves to. An
// empty controlsDir resolves against the built-in catalog.
func List(ctx context.Context, w io.Writer, controlsDir, format string) error {
	r, err := NewRenderer(format)
	if err != nil {
		return &ui.UserError{Err: err}
	}
	all, err := pack.LoadAll()
	if err != nil {
		return fmt.Errorf("load packs: %w", err)
	}
	metas, err := catalogMeta(ctx, controlsDir, controlsDir == "")
	if err != nil {
		return err
	}
	lines := make([]listLine, 0, len(all))
	for _, name := range pack.Names(all) {
		p := all[name]
		lines = append(lines, listLine{Name: p.Name, Title: p.Title, Controls: p.Resolve(metas)})
	}
	if err := r.Render(w, lines); err != nil {
		return fmt.Errorf("render pack list: %w", err)
	}
	return nil
}
