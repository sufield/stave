package stave_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/sufield/stave/pkg/stave"
)

// LoadControlsFromDisk walked every subdirectory and ran the (already
// recursive) loader on each one, so nested controls loaded once per
// parent directory: internal/controls gave 7,032 controls for 3,560 IDs.
func TestLoadControlsFromDisk_EachControlOnce(t *testing.T) {
	ctls, err := stave.LoadControlsFromDisk(context.Background(), "../../internal/controls")
	if err != nil {
		t.Fatal(err)
	}
	seen := map[stave.ControlID]bool{}
	for _, c := range ctls {
		if seen[c.ID] {
			t.Fatalf("control %s loaded more than once (%d controls total)", c.ID, len(ctls))
		}
		seen[c.ID] = true
	}
	if len(seen) < 3000 {
		t.Fatalf("loaded %d controls, want the whole catalog", len(seen))
	}
}

// A control file that does not parse is an error, not an empty catalog.
func TestLoadControlsFromDisk_BrokenFileIsAnError(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "CTL.X.001.yaml"), []byte("dsl_version: ctrl.v1\nid: CTL.X.001\nname: [broken\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctls, err := stave.LoadControlsFromDisk(context.Background(), dir)
	if err == nil {
		t.Fatalf("broken control file: want an error, got %d controls and no error", len(ctls))
	}
}
