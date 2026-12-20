package stave

import (
	"context"
	"fmt"

	ctlbuiltin "github.com/sufield/stave/internal/adapters/controls/builtin"
	ctlloader "github.com/sufield/stave/internal/adapters/controls/yaml"
	"github.com/sufield/stave/internal/adapters/observations"
	builtinpredicate "github.com/sufield/stave/internal/adapters/predicate"
	"github.com/sufield/stave/internal/core/asset"
	policy "github.com/sufield/stave/internal/core/controldef"
)

// builtinControls loads the embedded builtin control catalog with the
// alias resolver wired. Shared by the capability, search, and gaps
// accessors so the catalog is constructed one way everywhere.
func builtinControls() ([]policy.ControlDefinition, error) {
	store := ctlbuiltin.NewControlStore(
		ctlbuiltin.EmbeddedFS(),
		"embedded",
		ctlbuiltin.WithAliasResolver(builtinpredicate.ResolverFunc()),
	)
	controls, err := store.All()
	if err != nil {
		return nil, fmt.Errorf("load builtin controls: %w", err)
	}
	return controls, nil
}

// loadSnapshots loads every snapshot in dir via the observation
// loader. Errors if the directory holds no snapshots.
func loadSnapshots(ctx context.Context, dir string) ([]asset.Snapshot, error) {
	res, err := observations.NewObservationLoader().LoadSnapshots(ctx, dir)
	if err != nil {
		return nil, fmt.Errorf("load snapshots: %w", err)
	}
	if len(res.Snapshots) == 0 {
		return nil, fmt.Errorf("no snapshots found in %s", dir)
	}
	return res.Snapshots, nil
}

// LoadSnapshots loads every observation snapshot from dir. Returns
// an error if the directory holds no snapshots or cannot be read.
// Used by: stave-author.
func LoadSnapshots(ctx context.Context, dir string) ([]asset.Snapshot, error) {
	return loadSnapshots(ctx, dir)
}

// LoadControlsFromDisk loads every control definition under rootDir
// (the loader walks subdirectories itself and skips "_"-prefixed ones).
// The alias resolver is wired automatically. A file that does not parse
// is an error.
func LoadControlsFromDisk(ctx context.Context, rootDir string) ([]policy.ControlDefinition, error) {
	loader := ctlloader.NewControlLoader(ctlloader.WithAliasResolver(builtinpredicate.ResolverFunc()))
	controls, err := loader.LoadControls(ctx, rootDir)
	if err != nil {
		return nil, fmt.Errorf("load controls from %s: %w", rootDir, err)
	}
	return controls, nil
}

// NewControlRepository returns the control loader the stave binary uses
// for --controls directories (YAML with predicate aliases resolved).
// Used by: stave-author.
func NewControlRepository() ControlRepository {
	return ctlloader.NewControlLoader(ctlloader.WithAliasResolver(builtinpredicate.ResolverFunc()))
}
