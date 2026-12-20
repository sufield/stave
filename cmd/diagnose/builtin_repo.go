package diagnose

import (
	"context"
	"fmt"
	"os"

	"github.com/sufield/stave/cmd/cmdutil/compose"
	"github.com/sufield/stave/pkg/stave"
)

// BuiltinWhenNoDir wraps a control-repository factory so that an empty
// --controls loads the built-in catalog instead of the working directory.
func BuiltinWhenNoDir(newCtlRepo compose.CtlRepoFactory) compose.CtlRepoFactory {
	return func() (stave.ControlRepository, error) {
		repo, err := newCtlRepo()
		if err != nil {
			return nil, err
		}
		return builtinOrDir{dir: repo}, nil
	}
}

type builtinOrDir struct {
	dir stave.ControlRepository
}

func (r builtinOrDir) LoadControls(ctx context.Context, dir string) ([]stave.ControlDefinition, error) {
	if dir != "" {
		if info, err := os.Stat(dir); err != nil || !info.IsDir() {
			return nil, &stave.FixableError{
				Err:    fmt.Errorf("--controls %s is not a directory", dir),
				Fix:    "Pass an existing control directory to --controls, or leave --controls out to use the built-in catalog.",
				Reason: "Stave reads control YAML files from that directory, and there is no directory at that path.",
			}
		}
		controls, err := r.dir.LoadControls(ctx, dir)
		if err != nil {
			return nil, fmt.Errorf("load controls from %s: %w", dir, err)
		}
		return controls, nil
	}
	controls, err := stave.BuiltinControls()
	if err != nil {
		return nil, err //nolint:wrapcheck // facade already wraps with context
	}
	return controls, nil
}
