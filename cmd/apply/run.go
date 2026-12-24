package apply

import (
	"context"
	"fmt"
	"io"

	applyops "github.com/sufield/stave/internal/cli/ops/apply"
	"github.com/sufield/stave/internal/cli/ui"
)

// runApply is the single dispatch function called by the thin RunE wrapper.
// All CLI state has already been extracted into cs. Context flows as the
// first parameter per Go convention.
func runApply(ctx context.Context, opts *Options, cs cobraState) error {
	if err := runStrictIntegrityCheck(cs.GlobalFlags.Strict, cs.Stdout, cs.Stderr); err != nil {
		return err // already wrapped inside runStrictIntegrityCheck
	}

	cfg, err := Resolve(opts, cs)
	if err != nil {
		return decorateError(err)
	}

	sio, err := ResolveStandardIO(opts, cs)
	if err != nil {
		return fmt.Errorf("resolve output config: %w", err)
	}
	return runStandardApply(ctx, cs, opts, sio, cfg)
}

// runStrictIntegrityCheck validates the embedded pack registry when --strict
// is set, under a progress span. The registry check itself lives in the
// facade (applyops.StrictPackIntegrityCheck); the command adds the progress UI
// and the next-command hint.
func runStrictIntegrityCheck(strict bool, stdout, stderr io.Writer) error {
	if !strict {
		return nil
	}
	rt := ui.NewRuntime(stdout, stderr)
	done := rt.BeginProgress("perform strict integrity checks")
	defer done()
	if err := applyops.StrictPackIntegrityCheck(); err != nil {
		return ui.WithNextCommand(err, "stave packs list")
	}
	return nil
}
