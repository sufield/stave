package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// filteredReports writes one public bucket, the same bucket without the field
// that the control reads, and the control.
func filteredReports(t *testing.T) (dir string) {
	t.Helper()
	dir = t.TempDir()
	for _, d := range []string{"controls", "public", "missing"} {
		if err := os.Mkdir(filepath.Join(dir, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	writeFile(t, filepath.Join(dir, "controls", "c.yaml"), []byte(`dsl_version: ctrl.v1
id: CTL.PROBE.PUBLIC.001
name: No public read
description: Probe
domain: exposure
severity: high
classification: aggregate_check
type: unsafe_state
applicable_asset_types: [aws_s3_bucket]
unsafe_predicate:
  all:
    - field: properties.storage.kind
      op: eq
      value: bucket
    - field: properties.storage.access.public_read
      op: eq
      value: true
remediation:
  description: Probe
  action: Block public access.
`))
	for d, access := range map[string]string{"public": `,"access":{"public_read":true}`, "missing": ""} {
		for _, day := range []string{"1", "2"} {
			writeFile(t, filepath.Join(dir, d, day+".json"), []byte(`{"schema_version":"obs.v0.1","captured_at":"2026-01-0`+day+`T00:00:00Z","source":"deployed","assets":[{"id":"b","type":"aws_s3_bucket","vendor":"aws","properties":{"storage":{"kind":"bucket"`+access+`}}}]}`))
		}
	}
	return dir
}

// saveReport runs apply on the snapshots in from, and saves its JSON in name.
func saveReport(t *testing.T, dir, from, name string, flags ...string) map[string]any {
	t.Helper()
	out, errOut := runStaveIn(t, dir, append([]string{"apply", "-o", from, "--controls", "controls", "--eval-time", "2026-01-20T00:00:00Z", "--format", "json"}, flags...)...)
	writeFile(t, filepath.Join(dir, name), out)
	var report map[string]any
	if err := json.Unmarshal(out, &report); err != nil {
		t.Fatalf("%v\n%s", err, errOut)
	}
	return report
}

// A report that leaves results out says how many, and nothing that reads it may
// say that all is well.
func TestFilteredReportNeverPasses(t *testing.T) {
	t.Parallel()
	dir := filteredReports(t)
	saveReport(t, dir, "public", "full.json", "--include-atomic")
	if code, out := staveOut(t, dir, nil, "ci", "baseline", "save", "--in", "full.json", "--out", "full-baseline.json"); code != 0 {
		t.Fatalf("baseline of the full report: exit %d\n%s", code, out)
	}

	for _, tc := range []struct{ from, flag, record, says string }{
		{"public", "--indeterminate-only", "violations_omitted", "1 violation"},
		{"missing", "--findings-only", "indeterminate_omitted", "1 undecided result"},
	} {
		filtered, old := tc.from+".json", tc.from+"-old.json"
		report := saveReport(t, dir, tc.from, filtered, tc.flag)
		if report[tc.record] != 1.0 {
			t.Errorf("%s: %s = %v, want 1", tc.flag, tc.record, report[tc.record])
		}
		delete(report, tc.record) // as an older version wrote it
		data, err := json.Marshal(report)
		if err != nil {
			t.Fatal(err)
		}
		writeFile(t, filepath.Join(dir, old), data)

		if code, out := staveOut(t, dir, nil, "ci", "gate", "--in", filtered); code != 2 || !strings.Contains(out, tc.says) {
			t.Errorf("%s: gate exit %d, want 2 and %q:\n%s", tc.flag, code, tc.says, out)
		}
		if code, out := staveOut(t, dir, nil, "ci", "gate", "--in", old); code != 2 || !strings.Contains(out, "older version") {
			t.Errorf("%s, older version: gate exit %d, want 2:\n%s", tc.flag, code, out)
		}
		for _, format := range []string{"text", "sarif"} {
			want := map[string]string{"text": "Left out of this report: " + tc.says, "sarif": `"` + tc.record + `": 1`}[format]
			if _, out := staveOut(t, dir, nil, "apply", "-o", tc.from, "--controls", "controls", "--eval-time", "2026-01-20T00:00:00Z", "--format", format, tc.flag); !strings.Contains(out, want) {
				t.Errorf("%s, %s: no %q:\n%s", tc.flag, format, want, out)
			}
		}
		for _, file := range []string{filtered, old} {
			for _, args := range [][]string{
				{"ci", "gate", "--policy", "fail_on_any_violation", "--in", file},
				{"ci", "gate", "--policy", "fail_on_new_violation", "--in", file, "--baseline", "full-baseline.json"},
				{"ci", "baseline", "save", "--in", file, "--out", "saved-" + file},
				{"ci", "baseline", "check", "--in", file, "--baseline", "full-baseline.json"},
				{"diff", "full.json", file},
				{"diff", file, "full.json"},
			} {
				if code, out := staveOut(t, dir, nil, args...); code != 2 || !strings.Contains(out, "without --findings-only and --indeterminate-only") {
					t.Errorf("stave %s: exit %d, want 2 and the fix:\n%s", strings.Join(args, " "), code, out)
				}
			}
			if _, err := os.Stat(filepath.Join(dir, "saved-"+file)); err == nil {
				t.Errorf("a baseline was saved from %s", file)
			}
		}
	}
}

// The default report lists only chains when there are some. It counts the
// single-control findings that it leaves out.
func TestChainOnlyReportCountsTheRest(t *testing.T) {
	t.Parallel()
	data := readFile(t, "../../testdata/e2e/e2e-h1-shopify-98819/expected.out.json")
	var report struct {
		Omitted  bool  `json:"atomic_findings_omitted"`
		Count    int   `json:"violations_omitted"`
		Findings []any `json:"findings"`
	}
	if err := json.Unmarshal([]byte(data), &report); err != nil {
		t.Fatal(err)
	}
	if !report.Omitted || report.Count == 0 || len(report.Findings) != 0 {
		t.Errorf("got %+v, want a count of the findings left out", report)
	}
}

// A run with fewer controls may pass, but every reader of its report says what
// didn't run, and a finding of such a control isn't resolved.
func TestNarrowScopeIsSaid(t *testing.T) {
	t.Parallel()
	dir := filteredReports(t)
	second := strings.NewReplacer("CTL.PROBE.PUBLIC.001", "CTL.PROBE.KIND.001", "value: true", "value: \"never\"", "field: properties.storage.access.public_read", "field: properties.storage.kind")
	writeFile(t, filepath.Join(dir, "controls", "d.yaml"), []byte(second.Replace(readFile(t, filepath.Join(dir, "controls", "c.yaml")))))
	saveReport(t, dir, "public", "full.json", "--include-atomic")
	if code, out := staveOut(t, dir, nil, "ci", "baseline", "save", "--in", "full.json", "--out", "base.json"); code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	exclude := []string{"--exclude-controls", "CTL.PROBE.PUBLIC.001"}
	const says = "1 control didn't run (--exclude-controls CTL.PROBE.PUBLIC.001)"
	report := saveReport(t, dir, "public", "narrow.json", append(exclude, "--include-atomic")...)
	saveReport(t, dir, "public", "short.json", exclude...) // doesn't list which ones
	scope, _ := report["scope"].(map[string]any)
	if scope["controls_not_run"] != 1.0 || len(scope["not_run"].([]any)) != 1 {
		t.Errorf("scope = %v", scope)
	}
	at := []string{"--eval-time", "2026-01-20T00:00:00Z"}
	for _, tc := range []struct {
		args []string
		exit int
	}{
		{append([]string{"apply", "-o", "public", "--controls", "controls"}, slices.Concat(exclude, at)...), 0},
		{[]string{"ci", "gate", "--in", "narrow.json"}, 0},
		{[]string{"ci", "gate", "--in", "narrow.json", "--format", "json"}, 0},
		{[]string{"ci", "gate", "--policy", "fail_on_new_violation", "--in", "narrow.json", "--baseline", "base.json"}, 0},
		{append([]string{"ci", "gate", "--policy", "fail_on_overdue_upcoming", "-o", "public", "--controls", "controls"}, slices.Concat(exclude, at)...), 0},
	} {
		if code, out := staveOut(t, dir, nil, tc.args...); code != tc.exit || !strings.Contains(out, says) {
			t.Errorf("stave %s: exit %d, want %d and %q:\n%s", strings.Join(tc.args, " "), code, tc.exit, says, out)
		}
	}
	if _, out := staveOut(t, dir, nil, "ci", "gate", "--in", "full.json"); !strings.Contains(out, "only the controls in controls ran") {
		t.Errorf("the gate doesn't say that the built-in controls didn't run:\n%s", out)
	}
	for _, file := range []string{"narrow.json", "short.json"} {
		for _, args := range [][]string{
			{"ci", "baseline", "check", "--in", file, "--baseline", "base.json"},
			{"diff", "full.json", file},
		} {
			if code, out := staveOut(t, dir, nil, args...); code != 5 || !strings.Contains(out, "didn't run") || !strings.Contains(out, "1 undecided") {
				t.Errorf("stave %s: exit %d, want 5 and the finding as undecided:\n%s", strings.Join(args, " "), code, out)
			}
		}
	}
}
