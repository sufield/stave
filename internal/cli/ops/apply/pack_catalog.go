package apply

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/sufield/stave/internal/adapters/controls/builtin"
	predicates "github.com/sufield/stave/internal/adapters/predicate"
	"github.com/sufield/stave/internal/app/fieldcov"
	"github.com/sufield/stave/internal/controldata"
	policy "github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/internal/facade/applycore"
	"github.com/sufield/stave/pkg/stave"
	"github.com/sufield/stave/pkg/stave/pack"
)

// ControlSummary is the minimal control metadata pack resolution needs.
type ControlSummary struct {
	ID         string
	Severity   string
	AssetTypes []string // applicable_asset_types
	Fields     []string // property paths the predicate reads
}

// CatalogControlSummaries returns the id, severity, asset types and read
// fields of every control in the
// active catalog — the embedded builtin catalog when useBuiltin is true,
// otherwise the controls under controlsDir. Sorted by ID.
// Callers: outside this repository, in stave-collect.
func CatalogControlSummaries(ctx context.Context, controlsDir string, useBuiltin bool) ([]ControlSummary, error) {
	var out []ControlSummary
	if useBuiltin {
		store := builtin.NewControlStore(controldata.FS, "embedded",
			builtin.WithAliasResolver(predicates.ResolverFunc()))
		controls, err := store.All()
		if err != nil {
			return nil, fmt.Errorf("load builtin control catalog: %w", err)
		}
		out = summarize(controls)
	} else {
		controls, err := applycore.LoadControls(ctx, controlsDir)
		if err != nil {
			return nil, fmt.Errorf("load controls from %q: %w", controlsDir, err)
		}
		out = summarize(controls)
	}
	slices.SortFunc(out, func(a, b ControlSummary) int { return cmp.Compare(a.ID, b.ID) })
	return out, nil
}

func summarize(controls []policy.ControlDefinition) []ControlSummary {
	out := make([]ControlSummary, 0, len(controls))
	for i := range controls {
		c := &controls[i]
		types := make([]string, len(c.ApplicableAssetTypes))
		for j, t := range c.ApplicableAssetTypes {
			types[j] = string(t)
		}
		out = append(out, ControlSummary{
			ID: string(c.ID), Severity: c.Severity.String(),
			AssetTypes: types, Fields: fieldcov.ReadFields(c),
		})
	}
	return out
}

// ResolvePackControls expands one or more concern-pack names into the union of
// their control IDs, resolved against the active catalog. Returns nil for an
// empty packNames (callers then evaluate every control). An unknown pack name
// is an ErrInvalidInput so the CLI maps it to exit 2.
func ResolvePackControls(ctx context.Context, packNames []string, controlsDir string, useBuiltin bool) ([]string, error) {
	if len(packNames) == 0 {
		return nil, nil
	}
	sums, err := CatalogControlSummaries(ctx, controlsDir, useBuiltin)
	if err != nil {
		return nil, err
	}
	metas := make([]pack.ControlMeta, len(sums))
	for i, s := range sums {
		metas[i] = pack.ControlMeta{ID: s.ID, Severity: s.Severity}
	}
	seen := map[string]bool{}
	var ids []string
	for _, name := range packNames {
		p, perr := pack.Load(name)
		if perr != nil {
			return nil, fmt.Errorf("%w: %w", stave.ErrInvalidInput, perr)
		}
		for _, id := range p.Resolve(metas) {
			if !seen[id] {
				seen[id] = true
				ids = append(ids, id)
			}
		}
	}
	return ids, nil
}

// ResolveServiceControls returns the catalog control IDs belonging to any of the
// given AWS services (matched by control-ID domain, e.g. CTL.IAM.* -> iam).
// Empty services returns nil (the caller then evaluates every control). Used by
// `apply --services` for per-service-group evaluation.
func ResolveServiceControls(ctx context.Context, services []string, controlsDir string, useBuiltin bool) ([]string, error) {
	if len(services) == 0 {
		return nil, nil
	}
	sums, err := CatalogControlSummaries(ctx, controlsDir, useBuiltin)
	if err != nil {
		return nil, err
	}
	want := map[string]bool{}
	for _, s := range services {
		want[strings.ToLower(strings.TrimSpace(s))] = true
	}
	var ids []string
	for _, s := range sums {
		if want[pack.ServiceForControlID(s.ID)] {
			ids = append(ids, s.ID)
		}
	}
	return ids, nil
}
