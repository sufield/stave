package asset

import (
	"strings"
	"time"

	"github.com/sufield/stave/internal/core/kernel"
)

// SnapshotSource indicates the origin context of a snapshot.
type SnapshotSource string

const (
	SourceDeployed SnapshotSource = "deployed" // CI/CD or scheduled capture against production/staging
	SourcePlanned  SnapshotSource = "planned"  // IaC plan snapshot pre-deployment
	SourceLocal    SnapshotSource = "local"    // ad-hoc run from developer workstation
)

// Snapshot represents a point-in-time observation of infrastructure assets.
// Each snapshot captures the state of assets at a specific moment,
// identified by CapturedAt. Stave processes multiple snapshots to track
// how asset states change over time.
//
// Duplicate Asset.IDs within Assets are not validated at this layer:
// FindAsset returns the first match, BuildLifecyclesPerControl
// merges per-ID across snapshots. Producers (collectors,
// observation loaders) are responsible for deduping at write time;
// the snapshot type intentionally accepts whatever shape the wire
// format carries so a downstream loader can surface the duplicate
// rather than this type silently dropping rows.
type Snapshot struct {
	SchemaVersion kernel.Schema   `json:"schema_version"`
	GeneratedBy   *GeneratedBy    `json:"generated_by,omitempty"`
	Source        SnapshotSource  `json:"source"`
	CapturedAt    time.Time       `json:"captured_at"`
	Assets        []Asset         `json:"assets"`
	Identities    []CloudIdentity `json:"identities,omitempty"`
	// Sanitized is set by the sanitizer when properties have been
	// scrubbed. Evaluating a sanitized snapshot may produce different
	// results than the unsanitized original (a stripped property
	// triggers fail-closed predicates).
	Sanitized bool `json:"sanitized,omitempty"`
}

// FindAsset returns the asset with the given ID.
// Returns the asset and true if found, or a zero Asset and false if not present.
//
// FindAsset uses a pointer receiver (HasTimestamp uses a value receiver
// — see the type doc) so a nil *Snapshot would otherwise panic at
// s.Assets. Treat nil as "no assets" instead — callers that thread a
// possibly-unloaded snapshot through this method get the absent
// signal they expect.
//
// On asset-ID collisions (more than one asset with the same ID in
// the same snapshot) the first match wins. See the type-level note
// on Snapshot for the design choice.
func (s *Snapshot) FindAsset(id string) (Asset, bool) {
	if s == nil {
		return Asset{}, false
	}
	assetID := ID(id)
	for i := range s.Assets {
		if s.Assets[i].ID == assetID {
			return s.Assets[i], true
		}
	}
	return Asset{}, false
}

// HasTimestamp reports whether the snapshot has a captured timestamp.
func (s Snapshot) HasTimestamp() bool {
	return !s.CapturedAt.IsZero()
}

// GeneratedBy describes the tool that generated this observation.
type GeneratedBy struct {
	SourceType      kernel.ObservationSourceType `json:"source_type"`
	Tool            string                       `json:"tool,omitempty"`
	StaveVersion    string                       `json:"tool_version,omitempty"`
	Provider        string                       `json:"provider,omitempty"`
	ProviderVersion string                       `json:"provider_version,omitempty"`
	CollectedBy     string                       `json:"collected_by,omitempty"`
}

// Snapshots is an ordered collection of observation snapshots.
type Snapshots []Snapshot

// IsEmpty reports whether the collection has no snapshots.
func (s Snapshots) IsEmpty() bool {
	return len(s) == 0
}

// IsSingle reports whether the collection has exactly one snapshot.
func (s Snapshots) IsSingle() bool {
	return len(s) == 1
}

// IsMultiSnapshot reports whether the collection has more than one snapshot.
func (s Snapshots) IsMultiSnapshot() bool {
	return len(s) > 1
}

// UnsortedPair identifies a pair of snapshots that violates chronological order.
type UnsortedPair struct {
	snapshotAt  time.Time
	comesBefore time.Time
}

// Evidence implements the evidence operation.
func (p UnsortedPair) Evidence() map[string]string {
	return map[string]string{
		"snapshot_at":  p.snapshotAt.Format(time.RFC3339),
		"comes_before": p.comesBefore.Format(time.RFC3339),
	}
}

// FindFirstUnsortedPair finds the first snapshot pair that violates chronological order.
func (s Snapshots) FindFirstUnsortedPair() (UnsortedPair, bool) {
	for i := 1; i < len(s); i++ {
		if s[i].CapturedAt.Before(s[i-1].CapturedAt) {
			return UnsortedPair{
				snapshotAt:  s[i].CapturedAt,
				comesBefore: s[i-1].CapturedAt,
			}, true
		}
	}
	return UnsortedPair{}, false
}

// TemporalBounds returns the earliest and latest CapturedAt timestamps.
func (s Snapshots) TemporalBounds() (earliest, latest time.Time) {
	if len(s) == 0 {
		return earliest, latest
	}
	earliest, latest = s[0].CapturedAt, s[0].CapturedAt
	for _, snap := range s {
		if snap.CapturedAt.Before(earliest) {
			earliest = snap.CapturedAt
		}
		if snap.CapturedAt.After(latest) {
			latest = snap.CapturedAt
		}
	}
	return earliest, latest
}

// LastSeen returns, for each asset, when it was last captured.
func (s Snapshots) LastSeen() map[ID]time.Time {
	seen := map[ID]time.Time{}
	for i := range s {
		for _, a := range s[i].Assets {
			if s[i].CapturedAt.After(seen[a.ID]) {
				seen[a.ID] = s[i].CapturedAt
			}
		}
	}
	return seen
}

// Collector identifies who made a snapshot. The versions are left out, so an
// upgraded tool stays the same collector. The zero value stands for snapshots
// without generated_by.
type Collector struct {
	SourceType, Tool, Provider, CollectedBy string
}

// Collector returns who made the snapshot.
func (s Snapshot) Collector() Collector {
	g := s.GeneratedBy
	if g == nil {
		return Collector{}
	}
	return Collector{string(g.SourceType), g.Tool, g.Provider, g.CollectedBy}
}

func (c Collector) String() string {
	if c == (Collector{}) {
		return "files without generated_by"
	}
	var parts []string
	for _, f := range [][2]string{{"source_type", c.SourceType}, {"tool", c.Tool}, {"provider", c.Provider}, {"collected_by", c.CollectedBy}} {
		if f[1] != "" {
			parts = append(parts, f[0]+"="+f[1])
		}
	}
	return strings.Join(parts, " ")
}

// NewestPerCollector returns the newest snapshots of each collector: all those
// with the newest time, if there are several. The collectors are in the order
// of their first snapshot.
func (s Snapshots) NewestPerCollector() []Snapshots {
	index := map[Collector]int{}
	var newest []Snapshots
	for i := range s {
		c := s[i].Collector()
		n, ok := index[c]
		switch {
		case !ok:
			index[c] = len(newest)
			newest = append(newest, Snapshots{s[i]})
		case s[i].CapturedAt.After(newest[n][0].CapturedAt):
			newest[n] = Snapshots{s[i]}
		case s[i].CapturedAt.Equal(newest[n][0].CapturedAt):
			newest[n] = append(newest[n], s[i])
		}
	}
	return newest
}

// Unseen returns the assets that are in none of the collectors' newest
// snapshots, and when each was last seen. Whether such an asset was deleted, or
// is only not covered, can't be told.
func (s Snapshots) Unseen() map[ID]time.Time {
	unseen := s.LastSeen()
	for _, newest := range s.NewestPerCollector() {
		for id := range newest.LastSeen() {
			delete(unseen, id)
		}
	}
	return unseen
}

// UniqueAssetCount returns the number of distinct asset IDs across all snapshots.
func (s Snapshots) UniqueAssetCount() int {
	if len(s) == 0 {
		return 0
	}
	unique := make(map[ID]struct{}, len(s[0].Assets))
	for _, snap := range s {
		for _, a := range snap.Assets {
			unique[a.ID] = struct{}{}
		}
	}
	return len(unique)
}

// CountUnprovablySafe counts assets whose safety cannot be proven.
func CountUnprovablySafe(snapshots []Snapshot) int {
	count := 0
	for _, snap := range snapshots {
		for _, a := range snap.Assets {
			if !a.IsProvablySafe() {
				count++
			}
		}
	}
	return count
}
