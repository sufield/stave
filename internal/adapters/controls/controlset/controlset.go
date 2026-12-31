// Package controlset loads the controls a run evaluates from one or more
// sources: the built-in catalog and control directories, merged into one
// set, minus excluded control IDs.
package controlset

import (
	"cmp"
	"context"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"strings"

	"github.com/sufield/stave/internal/adapters/controls/builtin"
	ctlyaml "github.com/sufield/stave/internal/adapters/controls/yaml"
	builtinpredicate "github.com/sufield/stave/internal/adapters/predicate"
	appcontracts "github.com/sufield/stave/internal/core/contracts"
	policy "github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/internal/core/kernel"
	"github.com/sufield/stave/internal/platform/fsutil"
)

// Builtin is the --controls value that names the embedded catalog. A
// directory called builtin is written ./builtin.
const Builtin = "builtin"

// Spec says which controls a run evaluates.
type Spec struct {
	// Sources are Builtin or control directories, without duplicates.
	// Empty means the built-in catalog only.
	Sources []string
	// Exclude lists control IDs to drop; each must be in the loaded set.
	Exclude []string
	// SourcesName is what an error calls Sources; "" means
	// "--controls sources".
	SourcesName string
}

// New returns the Spec for raw --controls and --exclude-controls values:
// sources are trimmed and cleaned, and repeated sources are dropped.
func New(sources, exclude []string) Spec {
	var s Spec
	for _, raw := range sources {
		raw = strings.TrimSpace(raw)
		src := raw
		if raw != Builtin && raw != "" {
			src = fsutil.CleanUserPath(raw)
			if src == Builtin {
				src = "." + string(filepath.Separator) + Builtin
			}
		}
		if src != "" && !slices.Contains(s.Sources, src) {
			s.Sources = append(s.Sources, src)
		}
	}
	for _, id := range exclude {
		if id = strings.TrimSpace(id); id != "" && !slices.Contains(s.Exclude, id) {
			s.Exclude = append(s.Exclude, id)
		}
	}
	return s
}

// Dir returns the spec for one control directory; "" means the built-in
// catalog. It serves callers that take a single directory.
func Dir(dir string) Spec {
	if dir == "" {
		return Spec{}
	}
	return New([]string{dir}, nil)
}

func (s Spec) sources() []string {
	if len(s.Sources) == 0 {
		return []string{Builtin}
	}
	return s.Sources
}

// BuiltinOnly reports whether the spec is the built-in catalog alone.
func (s Spec) BuiltinOnly() bool {
	src := s.sources()
	return len(src) == 1 && src[0] == Builtin
}

// Dirs returns the control directories among the sources.
func (s Spec) Dirs() []string {
	var out []string
	for _, src := range s.sources() {
		if src != Builtin {
			out = append(out, src)
		}
	}
	return out
}

// Path is what reports name as the controls path: "" for the built-in
// catalog alone, else String.
func (s Spec) Path() string {
	if s.BuiltinOnly() {
		return ""
	}
	return s.String()
}

// String is the sources as --controls takes them, comma-separated.
func (s Spec) String() string { return strings.Join(s.sources(), ",") }

// ExcludedIDs returns Exclude as control IDs. Each one exists: Load
// fails on an ID that no source has.
func (s Spec) ExcludedIDs() []kernel.ControlID {
	ids := make([]kernel.ControlID, 0, len(s.Exclude))
	for _, id := range s.Exclude {
		ids = append(ids, kernel.ControlID(id))
	}
	return ids
}

// IsBuiltin returns a function that tells the built-in controls from the
// others, or nil when the sources aren't a mix of both.
func (s Spec) IsBuiltin() (func(kernel.ControlID) bool, error) {
	if len(s.Dirs()) == 0 || !slices.Contains(s.sources(), Builtin) {
		return nil, nil
	}
	ids, err := builtin.ControlIDs()
	if err != nil {
		return nil, err //nolint:wrapcheck // already says what failed
	}
	return func(id kernel.ControlID) bool { _, ok := slices.BinarySearch(ids, id); return ok }, nil
}

// UnloadedBuiltinIDs returns the IDs of the built-in controls when the
// built-in catalog is not a source, else nil. It parses no control.
func (s Spec) UnloadedBuiltinIDs() ([]kernel.ControlID, error) {
	if slices.Contains(s.sources(), Builtin) {
		return nil, nil
	}
	return builtin.ControlIDs() //nolint:wrapcheck // already says what failed
}

// Load returns the merged controls of every source, in source order, with
// the excluded IDs removed. A control ID found in two sources, or an
// excluded ID found in none, is an error. Defect warnings for directory
// controls go to warnings (nil logs them at debug level).
func (s Spec) Load(ctx context.Context, warnings io.Writer) ([]policy.ControlDefinition, error) {
	var out []policy.ControlDefinition
	from := map[kernel.ControlID]string{}
	for _, src := range s.sources() {
		controls, err := loadSource(ctx, src, warnings)
		if err != nil {
			return nil, err
		}
		for i := range controls {
			c := &controls[i]
			if first, dup := from[c.ID]; dup {
				return nil, &appcontracts.FixableError{
					Err:    fmt.Errorf("control %s is in both %s and %s", c.ID, first, src),
					Fix:    "Give the custom control its own ID (e.g. CTL.ACME.<SERVICE>.<NAME>.001), or drop one of the " + cmp.Or(s.SourcesName, "--controls sources"),
					Reason: "With two controls of one ID, a finding could not say which one fired, so Stave does not let one replace the other.",
				}
			}
			from[c.ID] = src
			out = append(out, *c)
		}
	}
	if len(s.Exclude) == 0 {
		return out, nil
	}
	for _, id := range s.Exclude {
		if _, ok := from[kernel.ControlID(id)]; !ok {
			return nil, &appcontracts.FixableError{
				Err:    fmt.Errorf("--exclude-controls %s: no such control in --controls %s", id, s),
				Fix:    "Check the control ID (stave lint or the control file shows it), or remove it from --exclude-controls",
				Reason: "An exclusion that matches nothing usually means a typo, and the control it meant to drop would still run.",
			}
		}
	}
	return slices.DeleteFunc(out, func(c policy.ControlDefinition) bool {
		return slices.Contains(s.Exclude, string(c.ID))
	}), nil
}

func loadSource(ctx context.Context, src string, warnings io.Writer) ([]policy.ControlDefinition, error) {
	if src == Builtin {
		controls, err := builtin.NewControlStore(builtin.EmbeddedFS(), "embedded",
			builtin.WithAliasResolver(builtinpredicate.ResolverFunc())).All()
		if err != nil {
			return nil, fmt.Errorf("load builtin controls: %w", err)
		}
		return controls, nil
	}
	loader := ctlyaml.NewControlLoader(ctlyaml.WithAliasResolver(builtinpredicate.ResolverFunc()), ctlyaml.WithWarnings(warnings))
	controls, err := loader.LoadControls(ctx, src)
	if err != nil {
		return nil, fmt.Errorf("load controls from %s: %w", src, err)
	}
	return controls, nil
}

// Repository returns s as a ControlRepository.
func (s Spec) Repository(warnings io.Writer) Repository {
	return Repository{Spec: s, Warnings: warnings}
}

// Repository serves a Spec through the ControlRepository interface, for
// code that asks a repository for controls by directory. The directory it
// is given is ignored: the Spec says what to load.
type Repository struct {
	Spec     Spec
	Warnings io.Writer
}

// LoadControls implements appcontracts.ControlRepository.
func (r Repository) LoadControls(ctx context.Context, _ string) ([]policy.ControlDefinition, error) {
	return r.Spec.Load(ctx, r.Warnings)
}
