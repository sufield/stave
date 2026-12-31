package stave

import (
	"errors"
	"fmt"
	"slices"

	ctlbuiltin "github.com/sufield/stave/internal/adapters/controls/builtin"
	"github.com/sufield/stave/internal/adapters/controls/controlset"
	ctlyaml "github.com/sufield/stave/internal/adapters/controls/yaml"
	builtinpredicate "github.com/sufield/stave/internal/adapters/predicate"
	appcontracts "github.com/sufield/stave/internal/core/contracts"
	policy "github.com/sufield/stave/internal/core/controldef"
)

// Builtin is the ControlSources and ChainSources entry that names the
// built-in catalog, as "builtin" does for --controls. A folder with this name is "./builtin".
const Builtin = controlset.Builtin

// controlSpec is the control set that a caller's ControlsDir and
// ControlSources select.
func controlSpec(dir string, sources []string) (controlset.Spec, error) {
	if len(sources) == 0 {
		return controlset.Dir(dir), nil
	}
	if dir != "" {
		return controlset.Spec{}, &FixableError{
			Err:    errors.New("ControlSources and ControlsDir are both set"),
			Fix:    "Set only ControlSources, and add the folder in ControlsDir to it",
			Reason: "ControlsDir replaces the built-in controls and ControlSources can add to them, so Stave can't tell which controls you want.",
		}
	}
	spec := controlset.New(sources, nil)
	spec.SourcesName = "entries in ControlSources"
	if slices.Contains(spec.Sources, ".") {
		return controlset.Spec{}, &FixableError{
			Err:    errors.New(`ControlSources has ".", the working folder`),
			Fix:    "Put the controls in a folder of their own and name that folder in ControlSources",
			Reason: "Stave reads every YAML file under a control folder, and the working folder usually has others too.",
		}
	}
	return spec, nil
}

// chainSources is where the chains of cfg come from: folders and Builtin.
// None means the built-in chains.
func chainSources(cfg Config) ([]string, error) {
	switch {
	case len(cfg.ChainSources) == 0 && cfg.ChainsDir == "":
		return nil, nil
	case len(cfg.ChainSources) == 0:
		dir := cfg.ChainsDir
		if dir == Builtin { // ChainsDir is always a folder
			dir = "./" + dir
		}
		return []string{dir}, nil
	case cfg.ChainsDir != "":
		return nil, &FixableError{
			Err:    errors.New("ChainSources and ChainsDir are both set"),
			Fix:    "Set only ChainSources, and add the folder in ChainsDir to it.",
			Reason: "ChainsDir replaces the built-in chains and ChainSources can add to them, so Stave can't tell which chains you want.",
		}
	case cfg.SkipChains:
		return nil, &FixableError{
			Err:    errors.New("ChainSources and SkipChains are both set"),
			Fix:    "Leave SkipChains false to evaluate the chains, or leave ChainSources empty.",
			Reason: "SkipChains evaluates no chain, so the chains in ChainSources would be ignored.",
		}
	}
	return controlset.New(cfg.ChainSources, nil).Sources, nil
}

// resolveControls loads the control set used by an evaluation. When
// dir is empty the embedded builtin catalog is preloaded and returned
// via ActivePolicies; no ControlRepository is needed. When dir is set,
// the YAML loader is returned and the workflow loads from disk.
//
// Used by [Gate]'s overdue path; the public [Apply] path delegates
// the same logic to applycore.Run.
func resolveControls(dir string) ([]policy.ControlDefinition, appcontracts.ControlRepository, error) {
	if dir != "" {
		loader := ctlyaml.NewControlLoader(ctlyaml.WithAliasResolver(builtinpredicate.ResolverFunc()))
		return nil, loader, nil
	}
	store := ctlbuiltin.NewControlStore(
		ctlbuiltin.EmbeddedFS(),
		"embedded",
		ctlbuiltin.WithAliasResolver(builtinpredicate.ResolverFunc()),
	)
	controls, err := store.All()
	if err != nil {
		return nil, nil, fmt.Errorf("load builtin controls: %w", err)
	}
	return controls, nil, nil
}
