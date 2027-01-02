package bisect

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/sufield/stave/internal/core/asset"
	appcontracts "github.com/sufield/stave/internal/core/contracts"
)

// LoadSnapshotDir reads all JSON snapshot files from a directory, parses
// them, sorts chronologically by CapturedAt, and returns the ordered slice.
// readFile must enforce size limits (e.g., fsutil.ReadFileLimited).
// Files that fail to parse are skipped with a warning.
func LoadSnapshotDir(dir string, readFile func(string) ([]byte, error), logger *slog.Logger) ([]asset.Snapshot, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, appcontracts.NewFileError("read snapshot folder", dir, err)
	}

	type loaded struct {
		snap asset.Snapshot
		name string
		data []byte
	}
	var files []loaded
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		path := filepath.Join(dir, entry.Name())
		data, err := readFile(path)
		if err != nil {
			logger.Warn("skipping unreadable snapshot", "path", path, "error", err)
			continue
		}

		var snap asset.Snapshot
		if err := json.Unmarshal(data, &snap); err != nil {
			logger.Warn("skipping unparseable snapshot", "path", path, "error", err)
			continue
		}
		if snap.CapturedAt.IsZero() {
			logger.Warn("skipping snapshot without captured_at", "path", path)
			continue
		}
		files = append(files, loaded{snap, entry.Name(), data})
	}

	if len(files) == 0 {
		return nil, appcontracts.NewFixableError(fmt.Errorf("no valid snapshots found in %q", dir),
			"Give the folder that holds the obs.v0.1 JSON files. `stave lint --observations` says what is wrong with them.", "")
	}

	// At equal times the content decides the order, so file names never do.
	slices.SortFunc(files, func(a, b loaded) int {
		return cmp.Or(a.snap.CapturedAt.Compare(b.snap.CapturedAt), bytes.Compare(a.data, b.data))
	})
	snapshots := make([]asset.Snapshot, len(files))
	names := make([]string, len(files))
	for i := range files {
		snapshots[i], names[i] = files[i].snap, files[i].name
	}
	if err := appcontracts.RejectConflicts(snapshots, names); err != nil {
		return nil, err //nolint:wrapcheck // names both files already.
	}

	return snapshots, nil
}
