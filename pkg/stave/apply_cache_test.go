package stave_test

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sufield/stave/pkg/stave"
)

// emptyHome points every folder a cache could be in at an empty one.
func emptyHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CACHE_HOME", home)
	t.Setenv("LocalAppData", home)
	t.Setenv("STAVE_ASSESSMENT_CACHE", "1") // only the CLI reads it
	return home
}

func filesIn(t *testing.T, dir string) (files []string) {
	t.Helper()
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			files = append(files, path)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}

// The report names ARNs, so the library saves it only where the caller says.
func TestApply_CachesOnlyInCacheDir(t *testing.T) {
	at := time.Date(2026, 1, 15, 0, 0, 0, 0, time.UTC)
	snapshots := t.TempDir()
	if err := os.WriteFile(filepath.Join(snapshots, "a.json"), []byte(oneUserSnapshot), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, config := range map[string]func() stave.Config{
		"Snapshot":     func() stave.Config { return stave.Config{Snapshot: strings.NewReader(oneUserSnapshot)} },
		"SnapshotsDir": func() stave.Config { return stave.Config{SnapshotsDir: snapshots} },
	} {
		t.Run(name, func(t *testing.T) {
			home := emptyHome(t)
			cfg := config()
			cfg.EvalTime, cfg.ControlIDPrefix, cfg.SkipChains = at, "CTL.IAM.ESCALATE.", true
			if _, err := stave.Apply(t.Context(), cfg); err != nil {
				t.Fatal(err)
			}
			if files := filesIn(t, home); len(files) != 0 {
				t.Errorf("no CacheDir, but Apply left %v", files)
			}

			cfg = config()
			cfg.EvalTime, cfg.ControlIDPrefix, cfg.SkipChains, cfg.CacheDir = at, "CTL.IAM.ESCALATE.", true, t.TempDir()
			if _, err := stave.Apply(t.Context(), cfg); err != nil {
				t.Fatal(err)
			}
			if saved, left := filesIn(t, cfg.CacheDir), filesIn(t, home); len(saved) != 1 || len(left) != 0 {
				t.Errorf("want one report in CacheDir and nothing else, got %v and %v", saved, left)
			}
		})
	}
}

// The gate's overdue policy runs the same assessment.
func TestGate_LeavesNoCache(t *testing.T) {
	snapshots := t.TempDir()
	if err := os.WriteFile(filepath.Join(snapshots, "a.json"), []byte(oneUserSnapshot), 0o600); err != nil {
		t.Fatal(err)
	}
	home := emptyHome(t)
	_, err := stave.Gate(t.Context(), stave.GateConfig{
		Policy: stave.GateFailOnOverdueUpcoming, ObservationsDir: snapshots,
		EvalTime: time.Date(2026, 1, 15, 0, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatal(err)
	}
	if files := filesIn(t, home); len(files) != 0 {
		t.Errorf("no CacheDir, but Gate left %v", files)
	}
}
