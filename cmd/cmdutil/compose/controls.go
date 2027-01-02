package compose

import (
	"context"
	"errors"
	"fmt"

	appcontracts "github.com/sufield/stave/internal/core/contracts"
	policy "github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/internal/core/kernel"
)

// ErrControlNotFound is returned when a control ID is not found in the loaded set.
var ErrControlNotFound = errors.New("control not found")

// FindControlByID loads controls from a directory and returns the one matching the given ID.
func FindControlByID(ctx context.Context, repo appcontracts.ControlRepository, dir string, id kernel.ControlID) (policy.ControlDefinition, error) {
	controls, err := repo.LoadControls(ctx, dir)
	if err != nil {
		return policy.ControlDefinition{}, fmt.Errorf("loading controls from %s: %w", dir, err)
	}
	for i := range controls {
		c := &controls[i]
		if c.ID == id {
			return *c, nil
		}
	}
	return policy.ControlDefinition{}, appcontracts.NewFixableError(fmt.Errorf("%w: %q in %s", ErrControlNotFound, id, dir),
		"Correct the ID (docs/controls/reference lists the built-in ones), or for a control of your own, give its folder with --controls.", "")
}
