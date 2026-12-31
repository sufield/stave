package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The CLI caches its report where the help says, and not when it is turned off.
func TestCacheFolder(t *testing.T) {
	t.Parallel()
	dir := flagFixture(t)
	for name, args := range map[string][]string{
		"apply": strings.Fields("apply " + folders),
		"gate":  strings.Fields("ci gate --policy fail_on_overdue_upcoming " + folders),
	} {
		for off, want := range map[string]int{"": 1, "1": 0} {
			home := t.TempDir()
			c := staveCmd(t, dir, []string{"STAVE_DISABLE_ASSESSMENT_CACHE=" + off, "HOME=" + home, "XDG_CACHE_HOME=" + home, "LocalAppData=" + home}, args...)
			out, _ := c.CombinedOutput()
			if code := c.ProcessState.ExitCode(); code != 0 && code != 3 && code != 5 { // a verdict, not an error
				t.Fatalf("%s: exit %d: %s", name, code, out)
			}
			// macOS has its cache folder in HOME, the others in the variable's.
			var files []string
			for _, root := range []string{home, filepath.Join(home, "Library", "Caches")} {
				found, err := filepath.Glob(filepath.Join(root, "stave", "assessments", "v1", "*.json"))
				if err != nil {
					t.Fatal(err)
				}
				files = append(files, found...)
			}
			if len(files) != want {
				t.Errorf("%s, STAVE_DISABLE_ASSESSMENT_CACHE=%q: %d cached reports, want %d", name, off, len(files), want)
			}
			for _, f := range files {
				if info, err := os.Stat(f); err != nil || info.Mode().Perm()&0o077 != 0 {
					t.Errorf("others can read %s: %v, %v", f, info.Mode(), err)
				}
			}
		}
	}
}
