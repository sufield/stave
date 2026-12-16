package forgecmd

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/sufield/stave/internal/core/contracts"
)

func TestLoadSnapshots_AcceptsSingleSnapshotAndBundle(t *testing.T) {
	_, _, single := acmPaths()
	if n, ok, err := SnapshotAssetCount(single); err != nil || !ok || n != 1 {
		t.Fatalf("single snapshot: count=%d loaded=%v err=%v", n, ok, err)
	}

	data, err := os.ReadFile(single)
	if err != nil {
		t.Fatal(err)
	}
	var snap map[string]any
	if err := json.Unmarshal(data, &snap); err != nil {
		t.Fatal(err)
	}
	delete(snap, "schema_version")
	bundle, _ := json.Marshal(map[string]any{"schema_version": "obs.v0.1", "snapshots": []any{snap}})
	path := filepath.Join(t.TempDir(), "bundle.json")
	if err := os.WriteFile(path, bundle, 0o600); err != nil {
		t.Fatal(err)
	}
	if n, ok, err := SnapshotAssetCount(path); err != nil || !ok || n != 1 {
		t.Fatalf("bundle: count=%d loaded=%v err=%v", n, ok, err)
	}
}

func TestLoadSnapshots_OtherShapeIsFixable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "junk.json")
	if err := os.WriteFile(path, []byte(`{"hello":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	_, _, err := SnapshotAssetCount(path)
	var fe *contracts.FixableError
	if !errors.As(err, &fe) {
		t.Fatalf("want a FixableError naming the shapes, got %v", err)
	}
	_, _, err = SnapshotAssetCount(filepath.Join(t.TempDir(), "missing.json"))
	if errors.As(err, &fe) || !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a missing file must stay a not-exist error, got %v", err)
	}
}
