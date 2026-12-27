package main

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

const (
	gateFieldEq = `type: unsafe_state
applicable_asset_types: [aws_s3_bucket]
params: {}
unsafe_predicate:
  all:
    - field: properties.storage.access.public_read
      op: eq
      value: true
`
	gateFieldNe = `type: unsafe_state
applicable_asset_types: [aws_s3_bucket]
params: {}
unsafe_predicate:
  all:
    - field: properties.storage.access.public_read
      op: ne
      value: false
`
	gateDuration = `type: unsafe_duration
applicable_asset_types: [aws_s3_bucket]
params: {}
unsafe_predicate:
  all:
    - field: properties.storage.access.public_read
      op: eq
      value: true
`
	open      = `{"public_read":true}`
	closed    = `{"public_read":false}`
	unread    = `{}`
	unreadNil = `{"public_read":null}`
)

type gateRun struct {
	exit int
	doc  struct {
		Pass          bool `json:"pass"`
		Overdue       int  `json:"overdue_upcoming"`
		Indeterminate int  `json:"indeterminate"`
	}
}

// overdueFixture writes one control and one snapshot per day (2026-01-01,
// 2026-01-11, 2026-01-21, ...). Each day maps a bucket ID to its access block.
func overdueFixture(t *testing.T, rule string, days ...map[string]string) (dir string, args []string) {
	t.Helper()
	dir = t.TempDir()
	for _, d := range []string{"obs", "controls"} {
		if err := os.Mkdir(filepath.Join(dir, d), 0o750); err != nil {
			t.Fatal(err)
		}
	}
	writeFile(t, filepath.Join(dir, "controls", "c.yaml"), []byte(`dsl_version: ctrl.v1
id: CTL.TEST.PUBLIC.001
name: No public read
description: Test control.
domain: exposure
severity: high
classification: state_assertion
`+rule))
	for i, buckets := range days {
		date := []string{"2026-01-01", "2026-01-11", "2026-01-21"}[i]
		assets := []map[string]any{}
		for id, access := range buckets {
			assets = append(assets, map[string]any{
				"id": id, "type": "aws_s3_bucket", "vendor": "aws",
				"properties": map[string]any{"storage": map[string]any{"kind": "bucket", "access": json.RawMessage(access)}},
			})
		}
		snap, err := json.Marshal(map[string]any{
			"schema_version": "obs.v0.1", "captured_at": date + "T00:00:00Z", "source": "deployed", "assets": assets,
		})
		if err != nil {
			t.Fatal(err)
		}
		writeFile(t, filepath.Join(dir, "obs", date+".json"), snap)
	}
	return dir, []string{"--controls", filepath.Join(dir, "controls"), "--observations", filepath.Join(dir, "obs"), "--format", "json"}
}

func runStave(t *testing.T, args ...string) ([]byte, int) {
	t.Helper()
	cmd := exec.Command("stave", args...)
	cmd.Env = append(os.Environ(), "STAVE_DISABLE_ASSESSMENT_CACHE=1")
	out, err := cmd.Output()
	var ee *exec.ExitError
	if err != nil && !errors.As(err, &ee) {
		t.Fatal(err)
	}
	if ee != nil && cmd.ProcessState.ExitCode() == 2 {
		t.Logf("stderr: %s", ee.Stderr)
	}
	return out, cmd.ProcessState.ExitCode()
}

// TestGateOverdue runs `stave ci gate --policy fail_on_overdue_upcoming` with
// the real binary.
func TestGateOverdue(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("runs the stave binary")
	}
	both := func(a string) []map[string]string { return []map[string]string{{"b": a}, {"b": a}} }
	accept := func(kind, entry string) string { return kind + ":\n  - " + entry + "\n    reason: accepted\n" }

	// No commas in the names: they end up in the temp dir, and --controls
	// splits on commas.
	for name, tc := range map[string]struct {
		rule, maxUnsafe, evalTime, accepted string
		days                                []map[string]string
		exit, overdue, indeterminate        int
	}{
		"unsafe for 10 days - limit 1h":    {days: both(open), maxUnsafe: "1h", exit: 3, overdue: 1},
		"unsafe for 10 days - limit 5000h": {days: both(open), maxUnsafe: "5000h", exit: 0},
		"unsafe for 1 day - limit 0":       {days: []map[string]string{{"b": open}}, evalTime: "2026-01-02T00:00:00Z", maxUnsafe: "0", exit: 3, overdue: 1},
		"unsafe for 1 day - default limit": {days: []map[string]string{{"b": open}}, evalTime: "2026-01-02T00:00:00Z", exit: 0},
		"bad limit":                        {days: both(open), maxUnsafe: "soon", exit: 2},
		"no snapshots":                     {maxUnsafe: "1h", exit: 2},
		"safe":                             {days: both(closed), maxUnsafe: "1h", exit: 0},

		"field missing":               {days: both(unread), maxUnsafe: "1h", exit: 5, indeterminate: 1},
		"field missing - op ne":       {rule: gateFieldNe, days: both(unread), maxUnsafe: "1h", exit: 5, indeterminate: 1},
		"unsafe - then field missing": {days: []map[string]string{{"b": open}, {"b": unread}}, maxUnsafe: "1h", exit: 5, indeterminate: 1},
		"unsafe then field missing - op ne": {rule: gateFieldNe,
			days: []map[string]string{{"b": open}, {"b": unread}}, maxUnsafe: "1h", exit: 5, indeterminate: 1},
		"one overdue - one undecided": {days: []map[string]string{{"b": open, "u": unread}}, maxUnsafe: "1h", exit: 3, overdue: 1},

		"undecided for lack of snapshots - not due": {rule: gateDuration, days: both(open), maxUnsafe: "5000h", exit: 5, indeterminate: 1},
		"exempted asset":       {days: both(open), maxUnsafe: "1h", accepted: accept("exemptions", "asset_pattern: b"), exit: 0},
		"acknowledged finding": {days: both(open), maxUnsafe: "1h", accepted: accept("acknowledgments", "control_id: CTL.TEST.PUBLIC.001\n    asset_id: b"), exit: 0},
		"excepted finding":     {days: both(open), maxUnsafe: "1h", accepted: accept("exceptions", "control_id: CTL.TEST.PUBLIC.001\n    asset_id: b\n    expiry_date: 2026-12-31"), exit: 0},
		"expired exception":    {days: both(open), maxUnsafe: "1h", accepted: accept("exceptions", "control_id: CTL.TEST.PUBLIC.001\n    asset_id: b\n    expiry_date: 2026-01-05"), exit: 3, overdue: 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if tc.rule == "" {
				tc.rule = gateFieldEq
			}
			if tc.evalTime == "" {
				tc.evalTime = "2026-01-11T00:00:00Z"
			}
			dir, args := overdueFixture(t, tc.rule, tc.days...)
			args = append(args, "--eval-time", tc.evalTime)
			if tc.maxUnsafe != "" {
				args = append(args, "--max-unsafe", tc.maxUnsafe)
			}
			if tc.accepted != "" {
				f := filepath.Join(dir, "accepted.yaml")
				writeFile(t, f, []byte(tc.accepted))
				args = append(args, "--acknowledgment-file", f)
			}
			out, exit := runStave(t, append([]string{"ci", "gate", "--policy", "fail_on_overdue_upcoming"}, args...)...)
			got := gateRun{exit: exit}
			if exit != 2 {
				if err := json.Unmarshal(out, &got.doc); err != nil {
					t.Fatalf("exit %d, output %q: %v", exit, out, err)
				}
			}
			if got.exit != tc.exit || got.doc.Overdue != tc.overdue || got.doc.Indeterminate != tc.indeterminate || got.doc.Pass != (tc.exit == 0) {
				t.Errorf("got %+v, want exit %d, overdue %d, indeterminate %d", got, tc.exit, tc.overdue, tc.indeterminate)
			}
		})
	}
}

// TestRiskSignalsMatchFindings checks that every risk signal of stave apply is
// about a control and asset that the same run found unsafe, never about an
// undecided one.
func TestRiskSignalsMatchFindings(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("runs the stave binary")
	}
	day := map[string]string{"open": open, "closed": closed, "unread": unread, "null": unreadNil}
	for name, tc := range map[string]struct {
		rule string
		days []map[string]string
		want []string // assets with a signal; ne finds null unsafe, as apply does
	}{
		"eq":                          {gateFieldEq, []map[string]string{day, day}, []string{"open"}},
		"ne":                          {gateFieldNe, []map[string]string{day, day}, []string{"null", "open"}},
		"unsafe - then undecided":     {gateFieldNe, []map[string]string{{"x": open}, {"x": unread}}, nil},
		"undecided - then unsafe":     {gateFieldEq, []map[string]string{{"x": unread}, {"x": open}}, []string{"x"}},
		"unsafe - undecided - unsafe": {gateFieldEq, []map[string]string{{"x": open}, {"x": unread}, {"x": open}}, []string{"x"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, args := overdueFixture(t, tc.rule, tc.days...)
			out, _ := runStave(t, append([]string{"apply", "--include-atomic", "--eval-time", "2026-01-31T00:00:00Z", "--max-unsafe", "1h"}, args...)...)
			type pair struct {
				Control string `json:"control_id"`
				Asset   string `json:"asset_id"`
			}
			var doc struct {
				Findings      []pair `json:"findings"`
				Indeterminate []pair `json:"indeterminate"`
				Signals       []pair `json:"risk_signals"`
			}
			if err := json.Unmarshal(out, &doc); err != nil {
				t.Fatalf("%q: %v", out, err)
			}
			found, undecided := map[pair]bool{}, map[pair]bool{}
			for _, p := range doc.Findings {
				found[p] = true
			}
			for _, p := range doc.Indeterminate {
				undecided[p] = true
			}
			for _, p := range doc.Signals {
				if !found[p] || undecided[p] {
					t.Errorf("signal for %v: found unsafe %v, undecided %v", p, found[p], undecided[p])
				}
			}
			var got []string
			for _, p := range doc.Signals {
				got = append(got, p.Asset)
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("signals for %v, want %v", got, tc.want)
			}
		})
	}
}

// TestMaxUnsafeZero checks that a limit of 0 means no unsafe time in every
// command that takes --max-unsafe, by flag and by STAVE_MAX_UNSAFE, and that
// leaving it out means 7 days.
func TestMaxUnsafeZero(t *testing.T) {
	if testing.Short() {
		t.Skip("runs the stave binary")
	}
	// Unsafe for one day.
	dir, args := overdueFixture(t, gateDuration, map[string]string{"b": open})
	safe, _ := overdueFixture(t, gateDuration, map[string]string{"b": closed})
	at := []string{"--eval-time", "2026-01-02T00:00:00Z"}
	args = append(args, at...)
	controls := args[:2]
	for name, tc := range map[string]struct {
		args            []string
		byDefault, zero int // exit codes
	}{
		"apply":            {append([]string{"apply"}, args...), 5, 3},
		"ci gate":          {append([]string{"ci", "gate", "--policy", "fail_on_overdue_upcoming"}, args...), 5, 3},
		"diagnose finding": {append([]string{"diagnose", "finding", "--control-id", "CTL.TEST.PUBLIC.001", "--asset-id", "b"}, args...), 4, 0},
		"diff":             {slices.Concat([]string{"diff", filepath.Join(safe, "obs"), filepath.Join(dir, "obs")}, controls, at), 0, 3},
	} {
		t.Run(name, func(t *testing.T) {
			if _, got := runStave(t, tc.args...); got != tc.byDefault {
				t.Errorf("without --max-unsafe: exit %d, want %d", got, tc.byDefault)
			}
			for _, v := range []string{"0", "0h", "0d"} {
				if _, got := runStave(t, append(slices.Clone(tc.args), "--max-unsafe", v)...); got != tc.zero {
					t.Errorf("--max-unsafe %s: exit %d, want %d", v, got, tc.zero)
				}
			}
			t.Setenv("STAVE_MAX_UNSAFE", "0")
			if _, got := runStave(t, tc.args...); got != tc.zero {
				t.Errorf("STAVE_MAX_UNSAFE=0: exit %d, want %d", got, tc.zero)
			}
		})
	}
}

// TestGateShowsUnevaluatedAssets checks that every policy says how many assets
// no control evaluates, and that the number doesn't change the verdict.
func TestGateShowsUnevaluatedAssets(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("runs the stave binary")
	}
	for _, tc := range []struct {
		name, access string
		uncovered    int
		exit         int
		text         string
	}{
		{"pass none", closed, 0, 0, ""},
		{"pass one", closed, 1, 0, "1 asset is not evaluated by any control"},
		{"pass two", closed, 2, 0, "2 assets are not evaluated by any control"},
		{"fail one", open, 1, 3, "1 asset is not evaluated by any control"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir, args := overdueFixture(t, gateFieldEq, map[string]string{"b": tc.access})
			assets := `{"id":"b","type":"aws_s3_bucket","vendor":"aws","properties":{"storage":{"kind":"bucket","access":` + tc.access + `}}}`
			for i := range tc.uncovered {
				assets += `,{"id":"q` + strconv.Itoa(i) + `","type":"aws_sqs_queue","vendor":"aws","properties":{"queue":{"name":"q"}}}`
			}
			writeFile(t, filepath.Join(dir, "obs", "2026-01-01.json"), []byte(
				`{"schema_version":"obs.v0.1","captured_at":"2026-01-01T00:00:00Z","source":"deployed","assets":[`+assets+`]}`))
			args = append(args[:4], "--eval-time", "2026-01-11T00:00:00Z", "--max-unsafe", "1h")
			eval, _ := runStave(t, append([]string{"apply", "--format", "json"}, args...)...)
			in, base := filepath.Join(dir, "eval.json"), filepath.Join(dir, "baseline.json")
			writeFile(t, in, eval)
			clean, cleanArgs := overdueFixture(t, gateFieldEq, map[string]string{"b": closed})
			evalClean, _ := runStave(t, append([]string{"apply", "--include-atomic", "--eval-time", "2026-01-11T00:00:00Z"}, cleanArgs...)...)
			writeFile(t, filepath.Join(clean, "eval.json"), evalClean)
			if out, exit := runStave(t, "ci", "baseline", "save", "--in", filepath.Join(clean, "eval.json"), "--out", base); exit != 0 {
				t.Fatalf("baseline save: exit %d %s", exit, out)
			}
			for policy, extra := range map[string][]string{
				"fail_on_any_violation":    {"--in", in},
				"fail_on_new_violation":    {"--in", in, "--baseline", base},
				"fail_on_overdue_upcoming": args,
			} {
				gate := append([]string{"ci", "gate", "--policy", policy}, extra...)
				out, exit := runStave(t, append(slices.Clone(gate), "--format", "json")...)
				var doc struct {
					Unevaluated *int `json:"unevaluated_assets"`
				}
				if err := json.Unmarshal(out, &doc); err != nil {
					t.Fatalf("%s: %q: %v", policy, out, err)
				}
				if exit != tc.exit || doc.Unevaluated == nil || *doc.Unevaluated != tc.uncovered {
					t.Errorf("%s: exit %d, %s; want exit %d, %d unevaluated", policy, exit, out, tc.exit, tc.uncovered)
				}
				text, _ := runStave(t, gate...)
				if has := strings.Contains(string(text), "not evaluated by any control"); has != (tc.text != "") || !strings.Contains(string(text), tc.text) {
					t.Errorf("%s: text %q, want %q", policy, text, tc.text)
				}
			}
		})
	}
}
