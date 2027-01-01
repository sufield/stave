// Package observations loads and validates observation snapshot files.
package observations

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	contractvalidator "github.com/sufield/stave/internal/contracts/validator"
	"github.com/sufield/stave/internal/core/asset"
	appcontracts "github.com/sufield/stave/internal/core/contracts"
	"github.com/sufield/stave/internal/core/evaluation"
	"github.com/sufield/stave/internal/core/kernel"
	platformcrypto "github.com/sufield/stave/internal/platform/crypto"
	"github.com/sufield/stave/internal/platform/fsutil"
)

// ObservationLoader loads snapshots from JSON files.
type ObservationLoader struct {
	validator contractvalidator.ObservationJSONValidator
}

var _ appcontracts.ObservationRepository = (*ObservationLoader)(nil)

// NewObservationLoader creates a new JSON observation loader with the default contract validator.
func NewObservationLoader() *ObservationLoader {
	return &ObservationLoader{validator: contractvalidator.New()}
}

// LoadSnapshots loads all JSON snapshots from the given directory.
// The snapshots are ordered by capture time, then by file content, so file
// names never change a result. Supports context cancellation.
// The returned LoadResult includes SHA-256 hashes of each file for auditability.
func (l *ObservationLoader) LoadSnapshots(ctx context.Context, dir string) (appcontracts.LoadResult, error) {
	if err := ctx.Err(); err != nil {
		return appcontracts.LoadResult{}, fmt.Errorf("load snapshots: %w", err)
	}

	entries, err := listObservationFiles(dir)
	if err != nil {
		return appcontracts.LoadResult{}, err
	}

	type fileData struct {
		name string
		path string
		data []byte
	}
	var obsFiles []fileData
	for _, entry := range entries {
		path := filepath.Join(dir, entry.Name())
		data, err := fsutil.ReadFileLimited(path)
		if err != nil {
			return appcontracts.LoadResult{}, fmt.Errorf("load snapshot %s: %w", path, err)
		}
		obsFiles = append(obsFiles, fileData{entry.Name(), path, data})
	}

	type entry struct {
		snap asset.Snapshot
		file string
		hash string
	}
	var loaded []entry
	fileHashes := make(map[string]string, len(obsFiles))

	for _, f := range obsFiles {
		if err := ctx.Err(); err != nil {
			return appcontracts.LoadResult{}, fmt.Errorf("load snapshots: %w", err)
		}

		snaps, hash, err := l.process(f.data, f.path)
		if err != nil {
			return appcontracts.LoadResult{}, fmt.Errorf("load snapshot %s: %w", f.path, err)
		}
		for _, snap := range snaps {
			loaded = append(loaded, entry{snap, f.name, hash})
		}
		fileHashes[f.name] = hash
	}

	slices.SortStableFunc(loaded, func(a, b entry) int {
		return cmp.Or(a.snap.CapturedAt.Compare(b.snap.CapturedAt), strings.Compare(a.hash, b.hash))
	})
	snapshots := make([]asset.Snapshot, len(loaded))
	names := make([]string, len(loaded))
	for i := range loaded {
		snapshots[i], names[i] = loaded[i].snap, loaded[i].file
	}
	if err := appcontracts.RejectConflicts(snapshots, names); err != nil {
		return appcontracts.LoadResult{}, err //nolint:wrapcheck // names both files already.
	}

	hashes := buildInputHashes(fileHashes)
	return appcontracts.LoadResult{Snapshots: snapshots, Hashes: hashes}, nil
}

// listObservationFiles reads a directory and returns JSON file entries
// sorted by name for deterministic loading.
func listObservationFiles(dir string) ([]os.DirEntry, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read observations: %w", err)
	}
	entries = slices.DeleteFunc(entries, func(e os.DirEntry) bool {
		return e.IsDir() || !strings.HasSuffix(strings.ToLower(e.Name()), ".json")
	})
	return entries, nil
}

// process is the single processing pipeline: detect shape →
// validate (single-file) or parse (bundle) → return snapshots + hash.
//
// Two accepted intake shapes:
//
//	{"schema_version":"obs.v0.1","captured_at":...,"assets":[...]}      // per-timestamp
//	{"schema_version":"obs.v0.1","snapshots":[{captured_at,assets},...]} // bundle
//
// Per-timestamp files run the full obs.v0.1 schema validator
// (additionalProperties: false rejects unexpected keys). Bundle
// files skip the per-file validator — bundle entries omit
// `schema_version` at the entry level so they would not pass the
// single-file schema by construction — and instead route through
// ParseBundle, which carries the bundle's own shape contract.
//
// The file-level hash is one entry per file regardless of how many
// snapshots a bundle expands to. The hash identifies the input
// artifact, not the snapshot count.
func (l *ObservationLoader) process(data []byte, source string) ([]asset.Snapshot, string, error) {
	return l.processShaped(data, source, probeShape(data))
}

// processShaped is process with the file's top-level shape already probed,
// so a caller that checked the shape does not decode the file again.
func (l *ObservationLoader) processShaped(data []byte, source string, shape fileShape) ([]asset.Snapshot, string, error) {
	hash := string(platformcrypto.HashBytes(data))

	if shape.isBundle() {
		snaps, err := l.parseBundle(data)
		if err != nil {
			return nil, "", err
		}
		return snaps, hash, nil
	}

	issues, err := l.validator.ValidateObservationJSON(data, contractvalidator.WithPrefix(source))
	if err != nil {
		return nil, "", fmt.Errorf("schema validation error: %w", err)
	}
	if issues.Failed() {
		return nil, "", &appcontracts.FixableError{
			Err:    fmt.Errorf("%w: %w", contractvalidator.ErrSchemaValidationFailed, issues),
			Fix:    schemaFix(data, source),
			Reason: "Stave evaluates only snapshots that match the obs.v0.1 schema, so a malformed snapshot could hide findings.",
		}
	}
	// Schema warnings are advisory: log them so the authoring
	// problem is visible without dropping the whole snapshot.
	// Mirrors the ControlLoader.loadOne pattern so observation and
	// control loading agree on what counts as fatal vs noisy.
	if issues.HasWarnings() {
		slog.Warn("observation schema validation warning",
			"source", source, "issues", issues.Error())
	}

	var snap asset.Snapshot
	if err := json.Unmarshal(data, &snap); err != nil {
		return nil, "", fmt.Errorf("unmarshal: %w", err)
	}
	if err := normalizeSnapshotTypes(&snap); err != nil {
		return nil, "", fmt.Errorf("invalid observation semantics: %w", err)
	}

	return []asset.Snapshot{snap}, hash, nil
}

// schemaFix says how to repair a snapshot that fails the schema.
func schemaFix(data []byte, where string) string {
	var snap struct {
		Attestation json.RawMessage `json:"attestation"`
	}
	if json.Unmarshal(data, &snap) == nil && snap.Attestation != nil {
		return `Remove the "attestation" field from ` + where + ", then rerun. Stave does not check signatures: verify the file with your own tool first."
	}
	return "Add or correct the fields listed above in " + where + ", then rerun."
}

func buildInputHashes(fileHashes map[string]string) *evaluation.InputHashes {
	// Walk fileHashes in sorted key order so the typedFiles map is
	// constructed deterministically. ComputeOverall already sorts
	// internally for hashing, but a deterministic build order
	// keeps any downstream consumer that reads the typed map
	// before re-hashing on the same iteration sequence (relevant
	// for trace logs that emit per-file hash lines during construction).
	names := make([]string, 0, len(fileHashes))
	for name := range fileHashes {
		names = append(names, name)
	}
	slices.Sort(names)

	typedFiles := make(map[evaluation.FilePath]kernel.Digest, len(fileHashes))
	for _, name := range names {
		typedFiles[evaluation.FilePath(name)] = kernel.Digest(fileHashes[name])
	}
	return &evaluation.InputHashes{
		Files:   typedFiles,
		Overall: computeOverall(typedFiles),
	}
}

// computeOverall returns one digest for all files. It hashes a
// "name=hash\n" line per file, in name order.
func computeOverall(files map[evaluation.FilePath]kernel.Digest) kernel.Digest {
	names := slices.Sorted(maps.Keys(files))
	var b strings.Builder
	for _, name := range names {
		b.WriteString(string(name) + "=" + string(files[name]) + "\n")
	}
	return platformcrypto.HashBytes([]byte(b.String()))
}
