package main

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// TestProgramSmall runs the real program once with apply and once with lint,
// on small data. It is the only test of this package that CI and make test
// also run under the race detector: there the program is the test binary, and
// a data race makes it exit with 66.
func TestProgramSmall(t *testing.T) {
	t.Parallel()
	in := []string{"--observations", "obs", "--controls", "./controls", "--eval-time", "2026-01-15T00:00:00Z"}
	for command, want := range map[string]int{"apply": 3, "lint": 0} {
		t.Run(command, func(t *testing.T) {
			t.Parallel()
			c := exec.CommandContext(t.Context(), "stave", append([]string{command}, in...)...)
			c.Dir = "testdata/sanitize"
			c.Env = append(os.Environ(), "STAVE_DISABLE_ASSESSMENT_CACHE=1")
			out, _ := c.CombinedOutput()
			if code := c.ProcessState.ExitCode(); code != want || strings.Contains(string(out), "DATA RACE") {
				t.Errorf("exit %d, want %d:\n%s", code, want, out)
			}
		})
	}
}
