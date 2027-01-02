// Package driftdiff computes the drift between the latest two observation
// snapshots in a directory and renders it as text or JSON. It is the engine
// behind internal/cli/ops/diff.DiffObservationDrift and the `stave diff --drift`
// command; the command keeps only flag wiring, the progress span, and the
// quiet/output handling.
package driftdiff

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/sufield/stave/internal/adapters/observations"
	"github.com/sufield/stave/internal/adapters/output"
	"github.com/sufield/stave/internal/core/asset"
	"github.com/sufield/stave/internal/core/contracts"
	"github.com/sufield/stave/internal/core/kernel"
	"github.com/sufield/stave/internal/facade/cmderr"
	"github.com/sufield/stave/internal/sanitize"
	"github.com/sufield/stave/internal/util/jsonutil"
)

// Config parameterizes [Run]. It mirrors the `stave diff --drift` flags
// plus the global --sanitize / --path-mode settings.
type Config struct {
	ObservationsDir string
	Format          string // text | json
	ChangeTypes     []string
	AssetTypes      []string
	AssetID         string
	SanitizeIDs     bool   // global --sanitize
	PathMode        string // global --path-mode ("" base, "full")
}

// ChangeTypeNames returns the valid --change-type filter values, for shell
// completion.
func ChangeTypeNames() []string { return asset.AllDriftTypes() }

// Run loads the latest two snapshots in cfg.ObservationsDir, computes the
// asset-level drift, applies the requested filter, sanitizes identifiers,
// and renders the delta in the requested format.
func Run(ctx context.Context, cfg Config) ([]byte, error) {
	switch cfg.Format {
	case "text", "json":
	default:
		return nil, &cmderr.InputError{Err: fmt.Errorf("unsupported format %q (expected: text | json)", cfg.Format)}
	}

	filter, err := buildFilter(cfg.ChangeTypes, cfg.AssetTypes, cfg.AssetID)
	if err != nil {
		return nil, err
	}

	delta, snapshots, err := computeDelta(ctx, cfg.ObservationsDir, filter)
	if err != nil {
		return nil, err
	}

	sanitizer := sanitize.Policy{SanitizeIDs: cfg.SanitizeIDs, PathMode: sanitize.PathMode(cfg.PathMode)}.NewSanitizer()
	sanitizer.AddNames(snapshots...)
	delta = output.SanitizeObservationDelta(sanitizer, delta)

	return render(cfg.Format, delta)
}

func computeDelta(ctx context.Context, dir string, filter asset.FilterOptions) (asset.InfrastructureDrift, []asset.Snapshot, error) {
	res, err := observations.NewObservationLoader().LoadSnapshots(ctx, dir)
	if err != nil {
		return asset.InfrastructureDrift{}, nil, fmt.Errorf("loading snapshots: %w", err)
	}
	snapshots := res.Snapshots
	if len(snapshots) < 2 {
		return asset.InfrastructureDrift{}, nil, contracts.NewFixableError(fmt.Errorf("--drift needs at least 2 snapshots, and %s has %d", dir, len(snapshots)),
			"Add a snapshot, or compare two files: `stave diff --drift <before> <after>`.", "")
	}

	if err = checkFilter(filter, snapshots); err != nil {
		return asset.InfrastructureDrift{}, nil, err
	}

	prev, curr, err := asset.GetStateTransition(snapshots)
	if err != nil {
		return asset.InfrastructureDrift{}, nil, fmt.Errorf("select latest snapshots: %w", err)
	}
	drift, err := asset.ComputeDrift(prev, curr)
	if err != nil {
		return asset.InfrastructureDrift{}, nil, fmt.Errorf("compute drift: %w", err)
	}
	return drift.ApplyFilter(filter), snapshots, nil
}

// checkFilter refuses an asset or type that no snapshot has: the empty result
// would look like "nothing changed".
func checkFilter(filter asset.FilterOptions, snapshots []asset.Snapshot) error {
	has := func(match func(*asset.Asset) bool) bool {
		for i := range snapshots {
			for j := range snapshots[i].Assets {
				if match(&snapshots[i].Assets[j]) {
					return true
				}
			}
		}
		return false
	}
	if id := filter.AssetID; id != "" && !has(func(a *asset.Asset) bool { return strings.Contains(a.ID.String(), id) }) {
		return contracts.NewFixableError(fmt.Errorf("--asset-id %q matches no asset in the snapshots", id),
			"Give an asset_id from the snapshots, or a part of one.", "")
	}
	for _, t := range filter.AssetTypes {
		if !has(func(a *asset.Asset) bool { return a.Type == t }) {
			return contracts.NewFixableError(fmt.Errorf("--asset-type %q: no asset in the snapshots has this type", t),
				"Give an asset type from the snapshots, such as aws_s3_bucket.", "")
		}
	}
	return nil
}

// buildFilter parses the raw flag values into an asset.FilterOptions. An
// invalid change-type wraps [InputError] (exit 2).
func buildFilter(changeTypes, assetTypes []string, assetID string) (asset.FilterOptions, error) {
	parsed, err := parseChangeTypes(changeTypes)
	if err != nil {
		return asset.FilterOptions{}, err
	}
	return asset.FilterOptions{
		ChangeTypes: parsed,
		AssetTypes:  toAssetTypes(assetTypes),
		AssetID:     strings.TrimSpace(assetID),
	}, nil
}

// parseChangeTypes validates and converts raw strings to asset.DriftType
// values. Empty entries are dropped; an unrecognised value is an input error.
func parseChangeTypes(raw []string) ([]asset.DriftType, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	out := make([]asset.DriftType, 0, len(raw))
	for _, s := range raw {
		val := strings.ToUpper(strings.TrimSpace(s))
		if val == "" {
			continue
		}
		ct := asset.DriftType(val)
		if !ct.IsValid() {
			return nil, &cmderr.InputError{Err: fmt.Errorf("invalid --change-type %q (supported: PROVISIONED, DECOMMISSIONED, RECONFIGURED)", s)}
		}
		out = append(out, ct)
	}
	return out, nil
}

// toAssetTypes converts raw strings to kernel.AssetType, dropping empties.
func toAssetTypes(raw []string) []kernel.AssetType {
	if len(raw) == 0 {
		return nil
	}
	out := make([]kernel.AssetType, 0, len(raw))
	for _, s := range raw {
		val := kernel.NewAssetType(s)
		if val != "" {
			out = append(out, val)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// render dispatches the delta to the format-specific renderer and returns
// the rendered bytes.
func render(format string, delta asset.InfrastructureDrift) ([]byte, error) {
	var buf strings.Builder
	switch format {
	case "json":
		if err := jsonutil.WriteIndented(&buf, delta); err != nil {
			return nil, fmt.Errorf("render diff output: %w", err)
		}
	case "text":
		if err := renderText(&buf, delta); err != nil {
			return nil, fmt.Errorf("render diff output: %w", err)
		}
	}
	return []byte(buf.String()), nil
}

// renderText generates a human-readable summary of asset changes.
//
// NOTE: when there are no changes it returns without flushing the bufio
// writer, so the buffered header is not emitted. This is preserved verbatim
// from the original command (locked by TestRenderText_EmptyChanges) to keep
// output byte-identical across the facade migration.
func renderText(w io.Writer, out asset.InfrastructureDrift) error {
	bw := bufio.NewWriter(w)

	var firstErr error
	printf := func(format string, args ...any) {
		if firstErr != nil {
			return
		}
		_, firstErr = fmt.Fprintf(bw, format, args...)
	}

	printf("Observation delta: %s -> %s\n",
		out.StartTime.Format(time.RFC3339),
		out.EndTime.Format(time.RFC3339))
	printf("Summary: added=%d removed=%d modified=%d total=%d\n\n",
		out.Summary.Provisioned(), out.Summary.Decommissioned(), out.Summary.Reconfigured(), out.Summary.Total())
	if firstErr != nil {
		return firstErr
	}

	if !out.HasChanges() {
		printf("No asset changes detected.\n")
		return firstErr
	}

	for _, c := range out.Changes {
		if firstErr != nil {
			break
		}
		printf("- %s [%s]\n", c.AssetID, c.Action)
		for _, p := range c.Drifts {
			printf("  * %s: %v -> %v\n", p.Attribute, p.OldValue, p.NewValue)
		}
	}
	if err := bw.Flush(); err != nil && firstErr == nil {
		return err
	}
	return firstErr
}
