package plan

import (
	"context"
	"fmt"
	"io"

	"github.com/spf13/cobra"

	"github.com/sufield/stave/cmd/cmdutil"
	"github.com/sufield/stave/cmd/cmdutil/cliflags"
	packlist "github.com/sufield/stave/cmd/pack"
	"github.com/sufield/stave/cmd/readiness"
	applyops "github.com/sufield/stave/internal/cli/ops/apply"
	"github.com/sufield/stave/internal/cli/ui"
	"github.com/sufield/stave/pkg/stave/pack"
)

// preview is the rendered plan.
type preview struct {
	Services []string              `json:"services,omitempty"`
	Pack     string                `json:"pack,omitempty"`
	Controls []pack.ServiceControl `json:"controls"`
}

// HasPack reports whether the plan targets an explicit pack rather than services.
func (p preview) HasPack() bool {
	return p.Pack != ""
}

func catalogMeta(ctx context.Context, o *options) ([]pack.ControlMeta, error) {
	sums, err := applyops.CatalogControlSummaries(ctx, o.controls, !o.controlsSet)
	if err != nil {
		return nil, fmt.Errorf("load control catalog: %w", err)
	}
	metas := make([]pack.ControlMeta, len(sums))
	for i, s := range sums {
		metas[i] = pack.ControlMeta{ID: s.ID, Severity: s.Severity}
	}
	return metas, nil
}

func run(cmd *cobra.Command, o *options) error {
	out := cmd.OutOrStdout()
	if cliflags.GetGlobalFlags(cmd).Quiet {
		out = io.Discard
	}
	controlsDir := ""
	if o.controlsSet {
		controlsDir = o.controls
	}
	switch {
	case o.packs:
		if err := packlist.List(cmd.Context(), out, controlsDir, o.format); err != nil {
			return fmt.Errorf("list packs: %w", err)
		}
		return nil
	case o.observations != "":
		pw, closePager := cmdutil.NewPager(cmd.Context(), out, !o.noPager && o.format != "json")
		err := readiness.Run(cmd.Context(), pw, readiness.Options{
			ObservationsDir: o.observations,
			ControlsDir:     controlsDir,
			ChainsDir:       o.chains,
			Format:          o.format,
		})
		if cerr := closePager(); cerr != nil && err == nil {
			err = cerr
		}
		return err
	}
	return runPreview(cmd.Context(), out, o)
}

func runPreview(ctx context.Context, out io.Writer, o *options) error {
	metas, err := catalogMeta(ctx, o)
	if err != nil {
		return err
	}
	all, err := pack.LoadAll()
	if err != nil {
		return fmt.Errorf("load packs: %w", err)
	}

	var controlIDs []string
	var services []string
	seen := map[string]bool{}
	add := func(ids []string) {
		for _, id := range ids {
			if !seen[id] {
				seen[id] = true
				controlIDs = append(controlIDs, id)
			}
		}
	}

	if o.pack != "" {
		p, perr := pack.Load(o.pack)
		if perr != nil {
			return &ui.UserError{Err: perr} // unknown pack -> exit 2
		}
		add(p.Resolve(metas))
		services = pack.ServicesForPack(p, metas)
	} else {
		for _, n := range pack.PacksForServices(o.services, all, metas) {
			add(all[n].Resolve(metas))
		}
		services = o.services
	}

	p := preview{Pack: o.pack, Controls: pack.ControlsByService(controlIDs, metas, services)}
	if o.pack == "" {
		p.Services = o.services
	}

	r, err := NewRenderer(o.format)
	if err != nil {
		return &ui.UserError{Err: err}
	}
	if err := r.Render(out, p); err != nil {
		return fmt.Errorf("render plan: %w", err)
	}
	return nil
}
