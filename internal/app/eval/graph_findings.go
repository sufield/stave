package eval

import (
	"strings"

	policy "github.com/sufield/stave/internal/core/controldef"
)

// soufflePrefix marks a chain dependency on a Soufflé relation, e.g.
// "reasoning.souffle.reachable_resource".
const soufflePrefix = "reasoning.souffle."

// graphDependencyResolver reports the status of a chain's upstream
// dependency. Stave runs no Soufflé relations, so those resolve to
// DependencyNotRun; snapshots do not record which collector features ran,
// so every other source resolves to DependencyUnknown.
type graphDependencyResolver struct{}

func (graphDependencyResolver) Status(source string) policy.DependencyStatus {
	if strings.HasPrefix(source, soufflePrefix) {
		return policy.DependencyNotRun
	}
	return policy.DependencyUnknown
}
