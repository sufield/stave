package applycmd

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/sufield/stave/internal/adapters/controls/controlset"
	"github.com/sufield/stave/internal/core/trace"
)

type reportEntry struct {
	ControlID     string   `json:"control_id"`
	AssetID       string   `json:"asset_id"`
	DataQuality   string   `json:"data_quality"`
	MissingFields []string `json:"missing_fields"`
}

type reportLists struct {
	Findings       []reportEntry `json:"findings"`
	Indeterminate  []reportEntry `json:"indeterminate"`
	MarkerFindings []reportEntry `json:"marker_findings"`
	RiskSignals    []reportEntry `json:"risk_signals"`
}

// TestTraceAgreesWithReport compares both files for every control and asset
// of every example snapshot. Four kinds of checks are only in the trace: a
// pass (the report lists no passes), a skipped check (the report names the
// exempted asset once), an undecided marker (no report lists it, because a
// marker is no check that can fail), and a control that names no asset type and
// lacks the fields to decide (NOT_APPLICABLE; the report omits it).
func TestTraceAgreesWithReport(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("evaluates every example snapshot")
	}
	dirs := exampleSnapshotDirs(t)
	if len(dirs) < 100 {
		t.Fatalf("found only %d example snapshots", len(dirs))
	}
	for _, dir := range dirs {
		t.Run(dir, func(t *testing.T) {
			t.Parallel()
			report, lt := applyWithTrace(t, dir)
			compareTrace(t, &report, &lt)
		})
	}
}

func exampleSnapshotDirs(t *testing.T) []string {
	t.Helper()
	var dirs []string
	err := filepath.WalkDir("../../../examples", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		// apps holds snapshots that its scripts collect; transforms holds
		// samples of a collector's raw output, which apply refuses.
		if d.IsDir() && (d.Name() == "apps" || d.Name() == "transforms") {
			return filepath.SkipDir
		}
		if dir := filepath.Dir(path); filepath.Ext(path) == ".json" && !slices.Contains(dirs, dir) {
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			if strings.Contains(string(data), `"obs.v0.1"`) {
				dirs = append(dirs, dir)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return dirs
}

// No built-in control has a time limit, so no example shows this verdict.
func TestTraceWithinLimit(t *testing.T) {
	t.Parallel()
	obs, controls := t.TempDir(), t.TempDir()
	write := func(path, text string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for day := 1; day <= 4; day++ {
		write(filepath.Join(obs, fmt.Sprintf("%d.json", day)), fmt.Sprintf(`{"schema_version":"obs.v0.1","captured_at":"2026-01-%02dT00:00:00Z","source":"deployed","assets":[
			{"id":"open","type":"aws_s3_bucket","vendor":"aws","properties":{"storage":{"access":{"public_read":true}}}},
			{"id":"closed","type":"aws_s3_bucket","vendor":"aws","properties":{"storage":{"access":{"public_read":false}}}},
			{"id":"unknown","type":"aws_s3_bucket","vendor":"aws","properties":{"storage":{"access":{}}}}]}`, day))
	}
	for id, limit := range map[string]string{"CTL.TEST.LIMIT.001": "168h", "CTL.TEST.OVERDUE.001": "24h"} {
		for suffix, kind := range map[string]string{"1": "unsafe_state", "2": "unsafe_duration"} {
			id := strings.TrimSuffix(id, "1") + suffix
			write(filepath.Join(controls, id+".yaml"), fmt.Sprintf(`dsl_version: ctrl.v1
id: %s
name: No public read
description: Test control.
domain: exposure
severity: high
classification: state_assertion
type: %s
applicable_asset_types: [aws_s3_bucket]
unsafe_predicate:
  all:
    - {field: properties.storage.access.public_read, op: eq, value: true}
params:
  max_unsafe_duration: "%s"
`, id, kind, limit))
		}
	}
	report, lt := applyWithTrace(t, obs, func(r *StandardRequest) {
		r.Controls = controlset.Spec{Sources: []string{controls}}
		r.EvalTime = "2026-01-04T00:00:00Z"
	})
	compareTrace(t, &report, &lt)
	got := map[string]trace.Verdict{}
	for i := range lt.Assessments {
		got[lt.Assessments[i].PolicyID+" "+lt.Assessments[i].ResourceID] = lt.Assessments[i].Verdict
	}
	want := map[string]trace.Verdict{}
	for _, suffix := range []string{"1", "2"} {
		want["CTL.TEST.LIMIT.00"+suffix+" open"] = trace.VerdictWithinLimit
		want["CTL.TEST.OVERDUE.00"+suffix+" open"] = trace.VerdictViolation
		for _, id := range []string{"CTL.TEST.LIMIT.00", "CTL.TEST.OVERDUE.00"} {
			want[id+suffix+" unknown"] = trace.VerdictInconclusive
			want[id+suffix+" closed"] = trace.VerdictPass
		}
	}
	// Four days don't cover a limit of seven, so these can't be decided yet.
	want["CTL.TEST.LIMIT.002 open"] = trace.VerdictInconclusive
	want["CTL.TEST.LIMIT.002 closed"] = trace.VerdictInconclusive
	if !maps.Equal(got, want) {
		t.Errorf("got  %v\nwant %v", got, want)
	}
}

func applyWithTrace(t *testing.T, dir string, change ...func(*StandardRequest)) (report reportLists, lt trace.LogicTrace) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "trace.json")
	req := StandardRequest{
		ObservationsDir: dir,
		Format:          "json",
		MaxUnsafe:       "168h",
		EvalTime:        "2027-01-01T00:00:00Z", // after every example snapshot
		TracePath:       path,
		IncludeAtomic:   true,
	}
	for _, f := range change {
		f(&req)
	}
	result, err := EvaluateStandard(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(result.Output, &report); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(data, &lt); err != nil {
		t.Fatal(err)
	}
	return report, lt
}

func compareTrace(t *testing.T, report *reportLists, lt *trace.LogicTrace) {
	t.Helper()
	type key struct{ control, asset string }
	type result struct {
		verdict trace.Verdict
		missing []string
	}
	want := map[key]result{}
	add := func(entries []reportEntry, verdict trace.Verdict) {
		for _, e := range entries {
			r := result{verdict, e.MissingFields}
			if e.DataQuality == "INDETERMINATE" { // undecided, and accepted by an exception
				r.verdict = trace.VerdictInconclusive
			}
			want[key{e.ControlID, e.AssetID}] = r
		}
	}
	add(report.RiskSignals, trace.VerdictWithinLimit) // the lists below decide first
	add(report.Findings, trace.VerdictViolation)
	add(report.Indeterminate, trace.VerdictInconclusive)
	add(report.MarkerFindings, trace.VerdictMarker)

	undecidedMarkers, passes, notApplicable, withinLimit := 0, 0, 0, 0
	for i := range lt.Assessments {
		a := &lt.Assessments[i]
		k := key{a.PolicyID, a.ResourceID}
		w, reported := want[k]
		delete(want, k)
		decision := lastStep(t, a)
		if decision["verdict"] != string(a.Verdict) {
			t.Errorf("%v: the last step says %v, the verdict is %s", k, decision["verdict"], a.Verdict)
		}
		if decision["reason"] == "" {
			t.Errorf("%v: %s without a reason", k, a.Verdict)
		}
		if a.Verdict == trace.VerdictPass {
			checkPassConditions(t, a)
		}
		if a.Verdict == trace.VerdictWithinLimit {
			withinLimit++
		}
		switch {
		case reported:
			if a.Verdict != w.verdict {
				t.Errorf("%v: the trace says %s, the report %s", k, a.Verdict, w.verdict)
			}
			if got := stringList(decision["missing_fields"]); !slices.Equal(got, w.missing) {
				t.Errorf("%v: the trace misses %v, the report %v", k, got, w.missing)
			}
		case a.Verdict == trace.VerdictPass:
			passes++
		case a.Verdict == trace.VerdictNotApplicable:
			notApplicable++
		case a.Verdict == trace.VerdictInconclusive && strings.Contains(a.PolicyID, ".MARKER."):
			undecidedMarkers++
		default:
			t.Errorf("%v: %s is only in the trace", k, a.Verdict)
		}
	}
	for k, w := range want {
		t.Errorf("%v: %s is only in the report", k, w.verdict)
	}
	if got, wantSum := lt.Summary, (trace.Summary{
		TotalAssessments: len(lt.Assessments),
		Violations:       len(report.Findings),
		Passes:           passes,
		Inconclusive:     len(report.Indeterminate) + undecidedMarkers,
		Markers:          len(report.MarkerFindings),
		NotApplicable:    notApplicable,
		WithinLimit:      withinLimit,
	}); got != wantSum {
		t.Errorf("summary %+v, want %+v", got, wantSum)
	}
}

func lastStep(t *testing.T, a *trace.Assessment) map[string]any {
	t.Helper()
	if len(a.Steps) == 0 || a.Steps[len(a.Steps)-1].Name != "verdict_decision" {
		t.Fatalf("%s on %s doesn't end with a verdict_decision step", a.PolicyID, a.ResourceID)
	}
	decision, _ := a.Steps[len(a.Steps)-1].Result.(map[string]any)
	return decision
}

// checkPassConditions requires that a pass names each field the control read,
// with its value or the note that it is missing.
func checkPassConditions(t *testing.T, a *trace.Assessment) {
	t.Helper()
	conditions, _ := a.Steps[len(a.Steps)-1].Input.([]any)
	if len(conditions) == 0 {
		t.Errorf("%s on %s passes, but the trace names no field", a.PolicyID, a.ResourceID)
	}
	read := false
	for _, c := range conditions {
		condition, _ := c.(map[string]any)
		// missing and present decide by whether the field is there.
		read = read || condition["missing"] != true || condition["operator"] == "missing" || condition["operator"] == "present"
		_, hasValue := condition["observed_value"]
		if condition["field"] == "" || condition["operator"] == "" || hasValue == (condition["missing"] == true) {
			t.Errorf("%s on %s: incomplete condition %v", a.PolicyID, a.ResourceID, condition)
		}
	}
	if !read {
		t.Errorf("%s on %s passes, but every field is missing", a.PolicyID, a.ResourceID)
	}
}

func stringList(v any) []string {
	list, _ := v.([]any)
	var out []string
	for _, e := range list {
		out = append(out, e.(string)) //nolint:forcetypeassert,errcheck // a panic fails the test
	}
	return out
}
