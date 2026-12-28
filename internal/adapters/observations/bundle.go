package observations

import (
	"encoding/json"
	"errors"
	"fmt"

	contractvalidator "github.com/sufield/stave/internal/contracts/validator"
	"github.com/sufield/stave/internal/core/asset"
	appcontracts "github.com/sufield/stave/internal/core/contracts"
	"github.com/sufield/stave/internal/core/kernel"
	"github.com/sufield/stave/internal/platform/fsutil"
)

// ObservationBundle represents a bundled observations file containing multiple snapshots.
type ObservationBundle struct {
	SchemaVersion kernel.Schema    `json:"schema_version"`
	Snapshots     []asset.Snapshot `json:"snapshots"`
}

// ParseBundle parses a bundle: a top-level `schema_version` and a
// non-empty `snapshots` array. Each entry is schema-checked exactly like a
// single obs.v0.1 file (unknown keys and wrong property types are errors),
// so a typo such as "propertes" is an input error in either format instead
// of an asset that silently loads with no properties.
func ParseBundle(data []byte) ([]asset.Snapshot, error) {
	return NewObservationLoader().parseBundle(data)
}

func (l *ObservationLoader) parseBundle(data []byte) ([]asset.Snapshot, error) {
	var bundle struct {
		SchemaVersion kernel.Schema     `json:"schema_version"`
		Snapshots     []json.RawMessage `json:"snapshots"`
	}
	if err := json.Unmarshal(data, &bundle); err != nil {
		return nil, fmt.Errorf("parse observations JSON: %w", err)
	}
	if bundle.SchemaVersion != kernel.SchemaObservation && bundle.SchemaVersion != "bundle.v1" {
		return nil, fmt.Errorf("unsupported schema version %q", bundle.SchemaVersion)
	}
	if len(bundle.Snapshots) == 0 {
		return nil, errors.New("observation bundle contains no snapshots (expected a top-level `snapshots` array)")
	}
	snaps := make([]asset.Snapshot, 0, len(bundle.Snapshots))
	sources := make([]string, 0, len(bundle.Snapshots))
	for i, raw := range bundle.Snapshots {
		entry, err := withObservationSchema(raw)
		if err != nil {
			return nil, fmt.Errorf("observation bundle snapshot %d: %w", i, err)
		}
		source := fmt.Sprintf("snapshots[%d]", i)
		issues, err := l.validator.ValidateObservationJSON(entry, contractvalidator.WithPrefix(source))
		if err != nil {
			return nil, fmt.Errorf("schema validation error: %w", err)
		}
		if issues.Failed() {
			return nil, &appcontracts.FixableError{
				Err:    fmt.Errorf("%w: %w", contractvalidator.ErrSchemaValidationFailed, issues),
				Fix:    "Add or correct the fields listed above in bundle entry " + source + ", then rerun.",
				Reason: "Each bundle entry must match the obs.v0.1 schema, as a single snapshot file must, so a malformed entry could hide findings.",
			}
		}
		var snap asset.Snapshot
		if err := json.Unmarshal(entry, &snap); err != nil {
			return nil, fmt.Errorf("observation bundle snapshot %d: %w", i, err)
		}
		if err := validateBundleSnapshot(&snap, i); err != nil {
			return nil, err
		}
		snaps = append(snaps, snap)
		sources = append(sources, source)
	}
	if err := appcontracts.RejectConflicts(snaps, sources); err != nil {
		return nil, err //nolint:wrapcheck // the caller adds the bundle's name.
	}
	return snaps, nil
}

// withObservationSchema gives a bundle entry the obs.v0.1 schema_version
// that the bundle wrapper hoists, so the single-file schema applies to it.
func withObservationSchema(raw json.RawMessage) ([]byte, error) {
	var entry map[string]json.RawMessage
	if err := json.Unmarshal(raw, &entry); err != nil {
		return nil, fmt.Errorf("snapshot is not a JSON object: %w", err)
	}
	if _, ok := entry["schema_version"]; !ok {
		entry["schema_version"] = json.RawMessage(`"` + string(kernel.SchemaObservation) + `"`)
	}
	return json.Marshal(entry)
}

func validateBundleSnapshot(snap *asset.Snapshot, idx int) error {
	if snap.CapturedAt.IsZero() {
		return fmt.Errorf("observation bundle snapshot %d is missing required `captured_at` timestamp", idx)
	}
	for j := range snap.Assets {
		if snap.Assets[j].ID == "" {
			return fmt.Errorf("observation bundle snapshot %d asset %d is missing required `id`", idx, j)
		}
		if err := snap.Assets[j].Type.Validate(); err != nil {
			return fmt.Errorf("observation bundle snapshot %d asset %d has invalid `type`: %w", idx, j, err)
		}
	}
	if err := normalizeSnapshotTypes(snap); err != nil {
		return fmt.Errorf("normalize snapshot %d: %w", idx, err)
	}
	return nil
}

// LoadFile reads one observation file in either accepted shape: a bundle
// with a `snapshots` array, or a single obs.v0.1 snapshot (schema-checked,
// as the directory loader does).
func LoadFile(path string) ([]asset.Snapshot, error) {
	data, err := fsutil.ReadFileLimited(path)
	if err != nil {
		return nil, fmt.Errorf("read observations file: %w", err)
	}
	shape := probeShape(data)
	if !shape.assetsKey && !shape.snapshotsKey {
		return nil, &appcontracts.FixableError{
			Err:    fmt.Errorf("%s is not an observation file: no top-level \"assets\" or \"snapshots\"", path),
			Fix:    `Pass an obs.v0.1 snapshot (top-level "assets") or a bundle (top-level "snapshots").`,
			Reason: "Stave reads assets from a snapshot, or from the latest snapshot in a bundle; this file has neither.",
		}
	}
	snaps, _, err := NewObservationLoader().processShaped(data, path, shape)
	if err != nil {
		return nil, err
	}
	return snaps, nil
}

// fileShape is what one decode of a file's top-level keys tells the
// loaders: whether it has "assets" (one snapshot) or "snapshots" (a
// bundle), and whether "snapshots" holds a value other than null.
type fileShape struct {
	assetsKey, snapshotsKey, snapshotsSet bool
}

// isBundle: a non-null "snapshots" and no "assets". A file with both is
// treated as a single snapshot.
func (s fileShape) isBundle() bool { return s.snapshotsSet && !s.assetsKey }

func probeShape(data []byte) fileShape {
	var probe map[string]json.RawMessage
	if json.Unmarshal(data, &probe) != nil {
		return fileShape{}
	}
	_, hasAssets := probe["assets"]
	snapshots, hasSnapshots := probe["snapshots"]
	return fileShape{
		assetsKey:    hasAssets,
		snapshotsKey: hasSnapshots,
		snapshotsSet: hasSnapshots && len(snapshots) > 0 && string(snapshots) != "null",
	}
}
