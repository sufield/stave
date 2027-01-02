package main

import (
	"path/filepath"
	"strings"
	"testing"
)

// Two traces with the same --eval-time are equal byte for byte. The second run
// finds its answer in the cache, but the trace must be complete.
func TestTraceIsTheSameWithTheCache(t *testing.T) {
	t.Parallel()
	dir, home := flagFixture(t), t.TempDir()
	vars := []string{"STAVE_ASSESSMENT_CACHE=1", "HOME=" + home, "XDG_CACHE_HOME=" + home}
	var traces []string
	for range 2 {
		c := staveCmd(t, dir, vars, append(strings.Fields("apply "+folders+" --eval-time 2026-01-15T00:00:00Z"), "--trace", "trace.json")...)
		if out, _ := c.CombinedOutput(); c.ProcessState.ExitCode() != 3 {
			t.Fatalf("exit %d: %s", c.ProcessState.ExitCode(), out)
		}
		traces = append(traces, readFile(t, filepath.Join(dir, "trace.json")))
	}
	if !strings.Contains(traces[0], "policy_id") || traces[0] != traces[1] {
		t.Errorf("the traces differ:\n%s", firstDifference(traces[0], traces[1]))
	}
}

// The user asked for a file. Without it, the run can't end like one that saved it.
func TestTraceThatCannotBeSavedIsAnError(t *testing.T) {
	t.Parallel()
	dir := flagFixture(t)
	code, out := staveOut(t, dir, nil, append(strings.Fields("apply "+folders+" --eval-time 2026-01-15T00:00:00Z"), "--trace", filepath.Join("missing", "t.json"))...)
	if code != 2 || !strings.Contains(out, "--trace") || !strings.Contains(out, "Fix:") {
		t.Errorf("exit %d, want 2 and the fix:\n%s", code, out)
	}
}

// A report from the cache lists the assets that are still within their limit.
func TestReportIsTheSameWithTheCache(t *testing.T) {
	t.Parallel()
	dir, controls := teamDir(t, teamFile{"a", "02T00:00", map[string]string{"x": bucketOpen}}), notSeenControls(t)
	home := t.TempDir()
	vars := []string{"STAVE_ASSESSMENT_CACHE=1", "HOME=" + home, "XDG_CACHE_HOME=" + home}
	var reports []string
	for range 2 {
		_, out := staveOut(t, dir, vars, "apply", "--observations", dir, "--controls", controls, "--max-unsafe", "168h", "--eval-time", "2026-01-03T00:00:00Z")
		reports = append(reports, out)
	}
	if !strings.Contains(reports[0], "inside its time limit") || reports[0] != reports[1] {
		t.Errorf("the reports differ: %s\n%s", firstDifference(reports[0], reports[1]), reports[0])
	}
}
