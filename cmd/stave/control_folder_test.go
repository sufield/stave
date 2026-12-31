package main

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// A control folder that gives no controls stops every command that evaluates
// controls, also next to the built-in ones, with exit code 2.
func TestControlFolderNoControls(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("runs the stave binary")
	}
	const obs = " --observations ../../examples/public-bucket/observations"
	empty := t.TempDir()
	missing := filepath.Join(empty, "missing")
	for _, command := range []string{
		"apply" + obs,
		"ci gate --policy fail_on_overdue_upcoming" + obs,
		"diagnose" + obs,
		"diagnose fingerprint",
		"diff ../../examples/public-bucket/observations ../../examples/public-bucket/observations",
		"lint" + obs,
		"plan" + obs,
	} {
		for folder, says := range map[string]string{empty: "has no controls", missing: "does not exist"} {
			for _, sources := range []string{folder, "builtin," + folder} {
				c := exec.CommandContext(t.Context(), "stave", append(strings.Fields(command), "--controls", sources)...)
				out, _ := c.CombinedOutput()
				if code := c.ProcessState.ExitCode(); code != 2 {
					t.Errorf("stave %s --controls %s: exit %d, want 2", command, sources, code)
				}
				for _, want := range []string{folder, says, "expected .yaml files with dsl_version: ctrl.v1", "Fix:"} {
					if !strings.Contains(string(out), want) {
						t.Errorf("stave %s --controls %s: the error lacks %q:\n%.600s", command, sources, want, out)
					}
				}
			}
		}
	}
}
