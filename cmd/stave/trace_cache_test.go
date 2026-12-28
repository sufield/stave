package main

import (
	"path/filepath"
	"strings"
	"testing"
)

// The second run finds its answer in the cache, but the trace must be complete.
func TestTraceIsTheSameWithTheCache(t *testing.T) {
	t.Parallel()
	dir, home := flagFixture(t), t.TempDir()
	vars := []string{"STAVE_DISABLE_ASSESSMENT_CACHE=", "HOME=" + home, "XDG_CACHE_HOME=" + home}
	var traces []string
	for range 2 {
		c := staveCmd(t, dir, vars, append(strings.Fields("apply "+folders), "--trace", "trace.json")...)
		if out, _ := c.CombinedOutput(); c.ProcessState.ExitCode() != 3 {
			t.Fatalf("exit %d: %s", c.ProcessState.ExitCode(), out)
		}
		traces = append(traces, withoutNoise(readFile(t, filepath.Join(dir, "trace.json"))))
	}
	if !strings.Contains(traces[0], "policy_id") || traces[0] != traces[1] {
		t.Errorf("the traces differ:\n%s", firstDifference(traces[0], traces[1]))
	}
}
