package stave

import (
	"context"
	"errors"
	"fmt"

	ctlyaml "github.com/sufield/stave/internal/adapters/controls/yaml"
	"github.com/sufield/stave/internal/app/readiness"
	"github.com/sufield/stave/internal/chaindata"
	"github.com/sufield/stave/internal/core/capabilities"
	policy "github.com/sufield/stave/internal/core/controldef"
)

// ReadinessReport lists the observed asset types and, per control and
// per chain, whether it can fire against the snapshot. Rows only: no
// counts, shares or ranking.
type ReadinessReport = readiness.Report

// ReadinessStatus is a control's or chain's readiness status.
type ReadinessStatus = readiness.Status

// Readiness statuses.
const (
	ReadinessCanFire       = readiness.StatusCanFire
	ReadinessBlocked       = readiness.StatusBlocked
	ReadinessIndeterminate = readiness.StatusIndeterminate
)

// ReadinessOptions configures [Readiness]. SnapshotsDir is required;
// the rest have sensible defaults.
//
// ControlsDir empty selects the embedded builtin catalog. Set it to
// a YAML control directory to forecast readiness against a fork.
//
// ControlSources lists where the controls come from, as in [Config].
// Setting ControlsDir too is an error.
//
// Controls, when set, is the control set to forecast; nothing is loaded
// from ControlsDir or ControlSources.
//
// ChainsDir empty omits chain readiness; the per-control forecast
// still runs. Set it to load chain YAML and populate the chain
// effectiveness block; a missing directory is non-fatal and reduces
// to the no-chains case.
type ReadinessOptions struct {
	SnapshotsDir   string
	ControlsDir    string
	ControlSources []string
	Controls       []ControlDefinition
	ChainsDir      string
}

// Readiness reports, for the snapshots in opts.SnapshotsDir, which
// asset types are present and whether each control and chain can fire.
// See [ReadinessOptions] for the knobs.
//
// Framework-scoped readiness belongs to [Compliance].
func Readiness(ctx context.Context, opts ReadinessOptions) (*ReadinessReport, error) {
	if opts.SnapshotsDir == "" {
		return nil, errors.New("stave.Readiness: SnapshotsDir is required")
	}
	spec, err := controlSpec(opts.ControlsDir, opts.ControlSources)
	if err != nil {
		return nil, fmt.Errorf("stave.Readiness: %w", err)
	}
	controls := opts.Controls
	switch {
	case controls != nil:
	case len(opts.ControlSources) > 0:
		controls, err = spec.Load(ctx, nil)
	default:
		controls, err = loadControlsOrBuiltin(ctx, opts.ControlsDir)
	}
	if err != nil {
		return nil, err //nolint:wrapcheck // already says what failed
	}
	snaps, err := loadSnapshots(ctx, opts.SnapshotsDir)
	if err != nil {
		return nil, err
	}
	chains, err := loadChainsOptional(opts.ChainsDir)
	if err != nil {
		return nil, err
	}
	report := readiness.Analyze(controls, chains, snaps)
	return &report, nil
}

// loadControlsOrBuiltin mirrors [resolveControls]'s dispatch but
// returns fully-loaded controls (no ControlRepository needed because
// there is no overdue/SLA path here). Empty dir → builtin; set dir
// → YAML loader. Shared by [Gaps] and [Readiness].
func loadControlsOrBuiltin(ctx context.Context, dir string) ([]policy.ControlDefinition, error) {
	if dir == "" {
		return builtinControls()
	}
	preloaded, loader, err := resolveControls(dir)
	if err != nil {
		return nil, err
	}
	if preloaded != nil {
		return preloaded, nil
	}
	controls, err := loader.LoadControls(ctx, dir)
	if err != nil {
		return nil, fmt.Errorf("load controls from %s: %w", dir, err)
	}
	return controls, nil
}

// loadChainsOptional loads chain YAML from dir using the builtin
// capability registry. Empty dir loads the embedded chain catalog, so
// every command sees all chains without a flag. A directory-not-found
// error returns no chains (a missing fork dir is non-fatal).
func loadChainsOptional(dir string) ([]policy.ChainDefinition, error) {
	if dir == "" {
		chains, err := ctlyaml.LoadChainsFS(chaindata.FS, "embedded", capabilities.Builtin())
		if err != nil {
			return nil, fmt.Errorf("load embedded chains: %w", err)
		}
		return chains, nil
	}
	chains, err := ctlyaml.LoadChains(dir, capabilities.Builtin())
	if err != nil {
		var notFound interface{ NotFound() bool }
		if errors.As(err, &notFound) && notFound.NotFound() {
			return nil, nil
		}
		return nil, fmt.Errorf("load chains from %s: %w", dir, err)
	}
	return chains, nil
}
