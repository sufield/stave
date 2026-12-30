package observations

import (
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/sufield/stave/internal/adapters/observations/schema"
	contractschema "github.com/sufield/stave/internal/contracts/schema"
	"github.com/sufield/stave/internal/core/asset"
	appcontracts "github.com/sufield/stave/internal/core/contracts"
	"github.com/sufield/stave/internal/core/kernel"
)

// Sentinel errors for observation normalization.
var (
	// ErrNilSnapshot is returned when a nil snapshot is passed for normalization.
	ErrNilSnapshot = errors.New("snapshot is nil")

	// ErrMissingTimestamp is returned when a snapshot lacks a valid captured_at timestamp.
	ErrMissingTimestamp = errors.New("captured_at must be a non-zero RFC3339 timestamp")
)

// normalizeSnapshotTypes performs post-unmarshal normalization on a snapshot.
//
// AssetType and Vendor are already normalized during json.Unmarshal via their
// UnmarshalJSON methods. This function handles the remaining concerns:
//   - nil snapshot and missing timestamp validation
//   - property value coercion (string-encoded bools/numbers from sloppy extractors)
//   - schema validation: surface "required field absent" warnings per asset
//     so a silent extractor regression becomes a visible log line, not an
//     invisible false-negative. The validation pass is non-fatal — a missing
//     required field is a warning, not an error, because the existing
//     property-bag pathway must keep working while the schema migration
//     proceeds. The CEL pathway is unchanged.
func normalizeSnapshotTypes(snapshot *asset.Snapshot) error {
	if snapshot == nil {
		return ErrNilSnapshot
	}
	if !snapshot.HasTimestamp() {
		return ErrMissingTimestamp
	}
	if snapshot.GeneratedBy == nil || snapshot.GeneratedBy.CollectedBy == "" {
		slog.Warn("observation missing collected_by — collector principal is unknown",
			"captured_at", snapshot.CapturedAt)
	}
	first := make(map[asset.ID]int, len(snapshot.Assets))
	for i := range snapshot.Assets {
		snapshot.Assets[i].NormalizeProperties(normalizeProperties)
		dropUnlistedKinds(&snapshot.Assets[i])
		// Two different entries for one ID make evaluation see one and
		// skip the other, so an unsafe asset can pass as safe. An exact
		// copy is harmless and stays accepted.
		id := snapshot.Assets[i].ID
		if j, ok := first[id]; ok {
			if !reflect.DeepEqual(snapshot.Assets[j], snapshot.Assets[i]) {
				msg := func(id string) string {
					return fmt.Sprintf("snapshot captured at %s lists asset %q twice with different contents", snapshot.CapturedAt.Format(time.RFC3339), id)
				}
				return &appcontracts.FixableError{
					Err:       errors.New(msg(string(id))),
					Fix:       "List each asset once per snapshot: remove or merge the conflicting entry in the collector output.",
					Reason:    "With two different entries for one asset, Stave would evaluate only one of them and could miss findings on the other.",
					Sanitized: func(s kernel.Sanitizer) string { return msg(s.ID(string(id))) },
				}
			}
			continue
		}
		first[id] = i
		if res, ok := schema.ValidateAsset(snapshot.Assets[i]); ok {
			// Only log when something is missing — quiet on the
			// happy path. Asset types without a registered schema
			// don't produce any log line at all.
			if len(res.MissingRequired) > 0 || len(res.MissingOptional) > 0 {
				schema.LogValidationResult(nil, res)
			}
		}
	}
	return nil
}

// dropUnlistedKinds takes out each kind that the list of asset types doesn't
// allow for the asset's type, and records it on the asset. A control that asks
// for the kind would pass the asset, although it never looked at it. Without
// the kind the control is undecided, as for any field that wasn't collected.
func dropUnlistedKinds(a *asset.Asset) {
	kinds := contractschema.AssetKinds(string(a.Type))
	for _, field := range slices.Sorted(maps.Keys(kinds)) {
		path := strings.Split(field, ".")
		parent, last := a.Properties, path[len(path)-1]
		for _, p := range path[:len(path)-1] {
			parent, _ = parent[p].(map[string]any)
		}
		v := parent[last]
		if v == nil {
			continue
		}
		value, ok := v.(string)
		if ok && slices.Contains(kinds[field], value) {
			continue
		}
		if !ok {
			value = fmt.Sprint(v)
		}
		delete(parent, last)
		a.UnlistedKinds = append(a.UnlistedKinds, asset.UnlistedKind{Field: field, Value: value, Expected: kinds[field]})
	}
}
