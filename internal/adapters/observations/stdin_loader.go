// Package observations also provides stdin-based snapshot loading.
package observations

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"reflect"

	"github.com/sufield/stave/internal/core/asset"
	appcontracts "github.com/sufield/stave/internal/core/contracts"
	"github.com/sufield/stave/internal/core/evaluation"
	"github.com/sufield/stave/internal/core/kernel"
	platformcrypto "github.com/sufield/stave/internal/platform/crypto"
	"github.com/sufield/stave/internal/platform/fsutil"
)

// LoadSnapshotFromReader loads a single snapshot from an io.Reader.
// This supports reading from stdin when using "-" as the observations path.
func (l *ObservationLoader) LoadSnapshotFromReader(ctx context.Context, r io.Reader, sourceName string) (asset.Snapshot, error) {
	if err := ctx.Err(); err != nil {
		return asset.Snapshot{}, fmt.Errorf("load snapshot from %s: %w", sourceName, err)
	}

	data, err := fsutil.LimitedReadAll(r, sourceName)
	if err != nil {
		return asset.Snapshot{}, fmt.Errorf("read from %s: %w", sourceName, err)
	}

	// Intentional discard: process() returns (snaps, hash, err) where
	// `hash` is platformcrypto.HashBytes(data) — the same digest the
	// caller (StdinObservationLoader.LoadSnapshots) already
	// computes from the same `data` bytes before invoking us. The
	// two hashes are identical by construction (same input, same
	// digest function), so dropping the inner one here keeps the
	// SnapshotReader interface narrow (single return, single error)
	// without losing information; the caller's recomputation is
	// the authoritative copy used in InputHashes.
	//
	// FOLLOW-UP: a future widening of SnapshotReader to return
	// (snap, hash, err) would let StdinObservationLoader skip the
	// upfront HashBytes call and reuse this one instead, removing
	// the duplicate hash work. Worth doing if the hash function
	// becomes more expensive than SHA-256.
	snaps, _, err := l.process(data, sourceName)
	if err != nil {
		return asset.Snapshot{}, err
	}

	// SnapshotReader is contractually a single-snapshot port (see
	// app/contracts/ports.go). Bundle inputs over this path are a
	// misuse — stdin/composition callers must hand off a single
	// per-timestamp document. Surfacing this as an explicit error
	// (rather than silently returning snaps[0]) keeps the callers
	// honest: dropping N-1 snapshots from a bundle would be a
	// silent data loss that the user has no way to notice.
	if len(snaps) != 1 {
		return asset.Snapshot{}, fmt.Errorf(
			"%s contains %d snapshots; single-snapshot reader (stdin / composition) supports only per-timestamp observations — use directory mode for multi-snapshot bundles",
			sourceName, len(snaps),
		)
	}

	return snaps[0], nil
}

// StdinObservationLoader wraps a SnapshotReader to read from stdin.
// It implements contracts.ObservationRepository for use with the apply command.
type StdinObservationLoader struct {
	loader appcontracts.SnapshotReader
	reader io.Reader
}

var _ appcontracts.ObservationRepository = (*StdinObservationLoader)(nil)

// NewStdinObservationLoader builds a stdin-style observation loader.
//
// Two parameters with two different contracts:
//
//   - loader is an OPTIONAL extension point. A nil falls back to the
//     standard ObservationLoader, so callers that don't need a custom
//     parser implementation can pass nil and inherit the default.
//   - r is the REQUIRED data source. A nil reader is a terminal
//     wiring bug — the previous shape silently substituted an empty
//     reader, which presented as "no data" and masked the missing
//     pipe (a forgotten os.Stdin, a misrouted dependency injection).
//     Returning an error here forces the wiring bug to surface at
//     constructor time instead of producing a silent empty-result
//     run that looks like a legitimate clean evaluation.
func NewStdinObservationLoader(loader appcontracts.SnapshotReader, r io.Reader) (*StdinObservationLoader, error) {
	if loader == nil {
		loader = NewObservationLoader()
	}
	if isNilReader(r) {
		return nil, fmt.Errorf("the snapshot reader is nil: %w", appcontracts.ErrInvalidInput)
	}
	return &StdinObservationLoader{
		loader: loader,
		reader: r,
	}, nil
}

// isNilReader reports whether r is nil or holds a nil pointer, such as an unset
// *bytes.Buffer, which panics when it is read.
func isNilReader(r io.Reader) bool {
	if r == nil {
		return true
	}
	v := reflect.ValueOf(r)
	return v.Kind() == reflect.Pointer && v.IsNil()
}

// LoadSnapshots implements contracts.ObservationRepository by reading from stdin.
// The dir parameter is ignored; data is read from the configured reader.
// Stdin data is hashed so that the report can list it in run.input_hashes.
func (s *StdinObservationLoader) LoadSnapshots(ctx context.Context, _ string) (appcontracts.LoadResult, error) {
	// Read in a goroutine so Ctrl-C (ctx cancellation) returns at once while
	// Stave waits on stdin. Go cannot interrupt a blocked read on os.Stdin, so
	// on cancel the goroutine stays parked until input, EOF or process exit;
	// Stave is a one-shot CLI, so the process exit reaps it.
	type readResult struct {
		data []byte
		err  error
	}
	// Buffered so the goroutine's send always succeeds even if the
	// caller has already returned via the ctx.Done() branch.
	ch := make(chan readResult, 1)
	go func() {
		// The reader is the caller's. A panic here would end the program, and
		// runtime.Goexit would leave the select below waiting.
		res := readResult{err: errors.New("the reader stopped without a result")}
		defer func() {
			if p := recover(); p != nil {
				res = readResult{err: fmt.Errorf("the reader panicked: %v", p)}
			}
			ch <- res
		}()
		data, err := fsutil.LimitedReadAll(s.reader, "stdin")
		res = readResult{data, err}
	}()

	var data []byte
	select {
	case <-ctx.Done():
		return appcontracts.LoadResult{}, fmt.Errorf("stdin read cancelled: %w", ctx.Err())
	case res := <-ch:
		if res.err != nil {
			return appcontracts.LoadResult{}, fmt.Errorf("read from stdin: %w", res.err)
		}
		data = res.data
	}
	hash := platformcrypto.HashBytes(data)

	snap, err := s.loader.LoadSnapshotFromReader(ctx, bytes.NewReader(data), "stdin")
	if err != nil {
		return appcontracts.LoadResult{}, fmt.Errorf("load snapshot from stdin: %w", err)
	}

	hashes := &evaluation.InputHashes{
		Files:   map[evaluation.FilePath]kernel.Digest{"stdin": hash},
		Overall: hash,
	}
	return appcontracts.LoadResult{Snapshots: []asset.Snapshot{snap}, Hashes: hashes}, nil
}
