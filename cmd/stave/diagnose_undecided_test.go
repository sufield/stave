package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A check that lacks data is undecided in the report. The diagnose commands
// must say so too: diagnose once reported [OK], and diagnose trace printed
// "true" or "false" for it.
func TestDiagnoseSaysUndecided(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("runs the stave binary")
	}
	control := func(id, kind string) string {
		return `dsl_version: ctrl.v1
id: ` + id + `
name: Test
description: Test control.
domain: exposure
severity: high
classification: state_assertion
type: ` + kind + `
applicable_asset_types: [aws_s3_bucket]
unsafe_predicate:
  all:
    - field: properties.storage.kind
      op: eq
      value: bucket
    - field: properties.storage.access.public_read
      op: eq
      value: true
`
	}
	dir := t.TempDir()
	for _, d := range []string{"obs", "controls"} {
		if err := os.Mkdir(filepath.Join(dir, d), 0o750); err != nil {
			t.Fatal(err)
		}
	}
	writeFile(t, filepath.Join(dir, "controls", "a.yaml"), []byte(control("CTL.TEST.PUBLIC.001", "unsafe_duration")))
	writeFile(t, filepath.Join(dir, "controls", "b.yaml"), []byte(control("CTL.TEST.PUBLIC.002", "unsafe_state")))
	for _, day := range []string{"01", "02"} {
		writeFile(t, filepath.Join(dir, "obs", day+".json"), []byte(`{"schema_version":"obs.v0.1","captured_at":"2026-01-`+day+
			`T00:00:00Z","source":"deployed","assets":[{"id":"unread","type":"aws_s3_bucket","vendor":"aws","properties":{"storage":{"kind":"bucket","access":{}}}}]}`))
	}
	run := func(wantExit int, args ...string) string {
		t.Helper()
		c := staveCmd(t, dir, nil, args...)
		out, _ := c.CombinedOutput()
		if got := c.ProcessState.ExitCode(); got != wantExit {
			t.Errorf("%s: exit %d, want %d:\n%s", strings.Join(args, " "), got, wantExit, out)
		}
		return string(out)
	}
	has := func(out string, wants ...string) {
		t.Helper()
		for _, want := range wants {
			if !strings.Contains(out, want) {
				t.Errorf("the output lacks %q:\n%s", want, out)
			}
		}
	}
	inputs := []string{"--controls", "controls", "--observations", "obs", "--eval-time", "2026-01-03T00:00:00Z"}
	report := run(5, append([]string{"apply", "--format", "json"}, inputs...)...)
	has(report, `"indeterminate"`)
	writeFile(t, filepath.Join(dir, "report.json"), []byte(report[strings.Index(report, "{"):strings.LastIndex(report, "}")+1]))

	for _, previous := range [][]string{nil, {"--previous-output", "report.json"}} {
		out := run(3, append(append([]string{"diagnose"}, inputs...), previous...)...)
		has(out, "2 undecided", "CTL.TEST.PUBLIC.001", "unread", "observation span")
		if strings.Contains(out, "under threshold") || strings.Contains(out, "[OK]") {
			t.Errorf("diagnose takes the missing field for an answer:\n%s", out)
		}
	}

	trace := []string{"diagnose", "trace", "--control", "CTL.TEST.PUBLIC.001", "--controls", "controls", "--observation", "obs/02.json", "--asset-id", "unread"}
	has(run(0, trace...), "undecided", "storage.access.public_read")
	has(run(0, append(trace, "--format", "json")...), `"result": null`, `"missing_fields"`, "storage.access.public_read")

	has(run(2, append([]string{"diagnose", "finding", "--control-id", "CTL.TEST.PUBLIC.002", "--asset-id", "unread"}, inputs...)...),
		"undecided", "storage.access.public_read")
}
