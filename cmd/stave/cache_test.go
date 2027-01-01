package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The CLI stores a report only when STAVE_ASSESSMENT_CACHE asks for it, where the
// help says, and only with --eval-time: without it no later run can use the report.
func TestCacheFolder(t *testing.T) {
	t.Parallel()
	dir := flagFixture(t)
	const in, at = "--controls controls --observations obs", " --eval-time 2026-01-15T00:00:00Z"
	for name, args := range map[string]string{
		"apply": "apply " + in,
		"gate":  "ci gate --policy fail_on_overdue_upcoming " + in,
	} {
		for _, tc := range []struct {
			on, evalTime string
			want         int
		}{{"", at, 0}, {"0", at, 0}, {"1", "", 0}, {"1", at, 1}} {
			home := t.TempDir()
			c := staveCmd(t, dir, []string{"STAVE_ASSESSMENT_CACHE=" + tc.on, "HOME=" + home, "XDG_CACHE_HOME=" + home, "LocalAppData=" + home}, strings.Fields(args+tc.evalTime)...)
			out, _ := c.CombinedOutput()
			if code := c.ProcessState.ExitCode(); code != 0 && code != 3 && code != 5 { // a verdict, not an error
				t.Fatalf("%s: exit %d: %s", name, code, out)
			}
			// macOS has its cache folder in HOME, the others in the variable's.
			var files []string
			for _, root := range []string{home, filepath.Join(home, "Library", "Caches")} {
				found, err := filepath.Glob(filepath.Join(root, "stave", "assessments", "v1", "*"))
				if err != nil {
					t.Fatal(err)
				}
				files = append(files, found...)
			}
			if len(files) != tc.want {
				t.Errorf("%s%s, STAVE_ASSESSMENT_CACHE=%q: %d cached reports, want %d", name, tc.evalTime, tc.on, len(files), tc.want)
			}
			for _, f := range files {
				if info, err := os.Stat(f); err != nil || info.Mode().Perm()&0o077 != 0 {
					t.Errorf("others can read %s: %v, %v", f, info.Mode(), err)
				}
			}
		}
	}
}
