package apply

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"

	ctlbuiltin "github.com/sufield/stave/internal/adapters/controls/builtin"
	"github.com/sufield/stave/internal/adapters/controls/controlset"
	builtinpack "github.com/sufield/stave/internal/adapters/controls/pack"
	"github.com/sufield/stave/internal/app/fieldcov"
	"github.com/sufield/stave/internal/core/contracts"
	policy "github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/internal/facade/applycore"
	"github.com/sufield/stave/pkg/stave/pack"
)

// ControlSummary is the minimal control metadata pack resolution needs.
type ControlSummary struct {
	ID         string
	Severity   string
	AssetTypes []string // applicable_asset_types
	Fields     []string // property paths the predicate reads
	Frameworks []string // keys of the compliance mappings
}

// CatalogControlSummaries returns the id, severity, asset types and read
// fields of every control in spec, sorted by ID.
func CatalogControlSummaries(ctx context.Context, spec controlset.Spec) ([]ControlSummary, error) {
	controls, err := applycore.LoadControls(ctx, spec)
	if err != nil {
		return nil, fmt.Errorf("load controls from %s: %w", spec, err)
	}
	out := summarize(controls)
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
		var frameworks []string
		for f := range c.Compliance {
			frameworks = append(frameworks, string(f))
		}
		out = append(out, ControlSummary{
			ID: string(c.ID), Severity: c.Severity.String(),
			AssetTypes: types, Fields: fieldcov.ReadFields(c), Frameworks: frameworks,
		})
	}
	return out
}

// ResolvePackControls expands one or more pack names into the union of
// their control IDs, resolved against the active catalog. Returns nil for an
// empty packNames (callers then evaluate every control). An unknown pack name
// is an ErrInvalidInput so the CLI maps it to exit 2.
func ResolvePackControls(ctx context.Context, packNames []string, spec controlset.Spec) ([]string, error) {
	if len(packNames) == 0 {
		return nil, nil
	}
	sums, err := CatalogControlSummaries(ctx, spec)
	if err != nil {
		return nil, err
	}
	return SelectPacks(packNames, sums)
}

// SelectPacks returns the controls of sums that are in any of the named packs.
func SelectPacks(packNames []string, sums []ControlSummary) ([]string, error) {
	packs, err := ListPacks(sums)
	if err != nil {
		return nil, err
	}
	var ids []string
	for _, name := range packNames {
		i := slices.IndexFunc(packs, func(p PackControls) bool { return p.Name == name })
		if i < 0 {
			names := make([]string, len(packs))
			for j, p := range packs {
				names[j] = p.Name
			}
			return nil, contracts.NewFixableError(fmt.Errorf("unknown pack %q (available: %s)", name, strings.Join(names, ", ")),
				"Give --pack one of these names. `stave plan --packs` says what is in each.", "")
		}
		ids = append(ids, packs[i].Controls...)
	}
	slices.Sort(ids)
	return slices.Compact(ids), nil
}

// PackControls is a pack with the controls it selects from a catalog.
type PackControls struct {
	Name     string   `json:"name"`
	Title    string   `json:"title"`
	Controls []string `json:"controls"`
}

// ListPacks returns the concern packs, and one pack for each compliance
// framework: every control in sums with a mapping to it.
func ListPacks(sums []ControlSummary) ([]PackControls, error) {
	concern, err := pack.LoadAll()
	if err != nil {
		return nil, fmt.Errorf("load packs: %w", err)
	}
	frameworks, err := builtinpack.FrameworkPacks()
	if err != nil {
		return nil, fmt.Errorf("load framework packs: %w", err)
	}
	metas := make([]pack.ControlMeta, len(sums))
	byFramework := map[string][]string{}
	for i, s := range sums {
		metas[i] = pack.ControlMeta{ID: s.ID, Severity: s.Severity}
		for _, f := range s.Frameworks {
			byFramework[f] = append(byFramework[f], s.ID)
		}
	}
	var out []PackControls
	for _, p := range concern {
		out = append(out, PackControls{Name: p.Name, Title: p.Title, Controls: p.Resolve(metas)})
	}
	for name, title := range frameworks {
		out = append(out, PackControls{Name: name, Title: title, Controls: byFramework[name]})
	}
	slices.SortFunc(out, func(a, b PackControls) int { return cmp.Compare(a.Name, b.Name) })
	return out, nil
}

// ResolveServiceControls returns the catalog control IDs belonging to any of the
// given AWS services (matched by control-ID domain, e.g. CTL.IAM.* -> iam).
// Empty services returns nil (the caller then evaluates every control). Used by
// `apply --services` for per-service-group evaluation.
func ResolveServiceControls(ctx context.Context, services []string, spec controlset.Spec) ([]string, error) {
	if len(services) == 0 {
		return nil, nil
	}
	sums, err := CatalogControlSummaries(ctx, spec)
	if err != nil {
		return nil, err
	}
	known := make([]string, len(sums))
	for i := range sums {
		known[i] = sums[i].ID
	}
	if err := CheckServices(services, known); err != nil {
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

// CheckServices refuses a service that no control is for, neither one of ids nor
// a built-in one. Skipping it would hide the typo.
func CheckServices(services, ids []string) error {
	builtin, err := ctlbuiltin.ControlIDs()
	if err != nil {
		return fmt.Errorf("list built-in controls: %w", err)
	}
	known := map[string]bool{}
	for _, id := range ids {
		known[pack.ServiceForControlID(id)] = true
	}
	for _, id := range builtin {
		known[pack.ServiceForControlID(id.String())] = true
	}
	for _, s := range services {
		if s = strings.ToLower(strings.TrimSpace(s)); s != "" && !known[s] {
			return contracts.NewFixableError(fmt.Errorf("--services %q: no control is for this service", s),
				"Use the second part of a control ID in small letters: s3 for CTL.S3.PUBLIC.001.", "")
		}
	}
	return nil
}
