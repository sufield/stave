package main

import (
	"encoding/json"
	"os"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// teamFile is one snapshot of a team's collector. An empty team leaves out
// generated_by. at is a day and time in January 2026.
type teamFile struct {
	team, at string
	assets   map[string]string
}

func teamDir(t *testing.T, files ...teamFile) string {
	t.Helper()
	dir := t.TempDir()
	for i, f := range files {
		by := ""
		if f.team != "" {
			by = fmt.Sprintf(`"generated_by":{"source_type":"custom","tool":"collect","collected_by":%q},`, f.team)
		}
		var list []string
		for id, props := range f.assets {
			list = append(list, fmt.Sprintf(`{"id":%q,"type":"aws_s3_bucket","vendor":"aws","properties":%s}`, id, props))
		}
		slices.Sort(list)
		writeFile(t, filepath.Join(dir, fmt.Sprintf("%d.json", i)), fmt.Appendf(nil,
			`{"schema_version":"obs.v0.1",%s"captured_at":"2026-01-%s:00Z","source":"deployed","assets":[%s]}`, by, f.at, strings.Join(list, ",")))
	}
	return dir
}

var newestPerCollector = []struct {
	name          string
	before, after []teamFile
	want          string // the list bucket x is in, from folders
	exit          int
	files         string // the same from evaluation files; "" if it is want
	lastSeen      string // in stave apply on all files; "" when seen
}{
	{
		name:   "two teams five minutes apart",
		before: []teamFile{{"a", "02T00:00", map[string]string{"x": bucketOpen}}, {"b", "02T00:05", map[string]string{"y": bucketOpen}}},
		after:  []teamFile{{"a", "05T00:00", map[string]string{"x": bucketShut}}, {"b", "05T00:05", map[string]string{"y": bucketShut}}},
		want:   "remediated", exit: 0,
	},
	{
		name:   "two teams still open",
		before: []teamFile{{"a", "02T00:00", map[string]string{"x": bucketOpen}}, {"b", "02T00:05", map[string]string{"y": bucketShut}}},
		after:  []teamFile{{"a", "05T00:00", map[string]string{"x": bucketOpen}}, {"b", "05T00:05", map[string]string{"y": bucketShut}}},
		want:   "open", exit: 3,
	},
	{
		name:   "one team dropped it",
		before: []teamFile{{"a", "02T00:00", map[string]string{"x": bucketOpen, "z": bucketShut}}, {"b", "02T00:05", map[string]string{"y": bucketShut}}},
		after:  []teamFile{{"a", "05T00:00", map[string]string{"z": bucketShut}}, {"b", "05T00:05", map[string]string{"y": bucketShut}}},
		want:   "not_seen 2026-01-02T00:00:00Z", exit: 5,
		lastSeen: "2026-01-02T00:00:00Z",
	},
	{
		name:   "both teams list it and one dropped it",
		before: []teamFile{{"a", "02T00:00", map[string]string{"x": bucketOpen}}, {"b", "02T00:05", map[string]string{"x": bucketOpen, "y": bucketShut}}},
		after:  []teamFile{{"a", "05T00:00", map[string]string{"x": bucketShut}}, {"b", "05T00:05", map[string]string{"y": bucketShut}}},
		want:   "remediated", exit: 0,
	},
	{
		name:   "files without generated_by are one group",
		before: []teamFile{{"", "02T00:00", map[string]string{"x": bucketOpen}}, {"", "02T00:05", map[string]string{"x": bucketOpen, "y": bucketShut}}},
		after:  []teamFile{{"", "05T00:00", map[string]string{"x": bucketShut}}, {"", "05T00:05", map[string]string{"y": bucketShut}}},
		want:   "not_seen 2026-01-05T00:00:00Z", exit: 5,
		lastSeen: "2026-01-05T00:00:00Z",
	},
	{
		name:   "several files of one collector with the same time",
		before: []teamFile{{"a", "02T00:00", map[string]string{"x": bucketOpen}}, {"a", "02T00:00", map[string]string{"y": bucketShut}}},
		after:  []teamFile{{"a", "05T00:00", map[string]string{"x": bucketShut}}, {"a", "05T00:00", map[string]string{"y": bucketShut}}},
		want:   "remediated", exit: 0,
	},
	{
		// Its team's newest file is still the old one, and shows it open. The
		// after file alone can't know that team, so it only says "not seen".
		name:   "only the other team collected again",
		before: []teamFile{{"a", "02T00:00", map[string]string{"x": bucketOpen}}, {"b", "02T00:05", map[string]string{"y": bucketShut}}},
		after:  []teamFile{{"b", "05T00:05", map[string]string{"y": bucketShut}}},
		want:   "open", exit: 3,
		files: "not_seen 2026-01-02T00:00:00Z",
	},
	{
		// The two old files have the same time.
		name:   "only one of two teams with the same time collected again",
		before: []teamFile{{"a", "02T00:00", map[string]string{"x": bucketOpen}}, {"b", "02T00:00", map[string]string{"y": bucketShut}}},
		after:  []teamFile{{"b", "02T00:00", map[string]string{"y": bucketShut}}, {"b", "05T00:00", map[string]string{"y": bucketShut}}},
		want:   "open", exit: 3,
		files: "not_seen 2026-01-02T00:00:00Z",
	},
}

// TestNewestIsPerCollector: an asset is seen if it is in the newest file of
// its collector, in stave diff, stave ci baseline check and stave apply.
func TestNewestIsPerCollector(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("runs the stave binary")
	}
	for _, tc := range newestPerCollector {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			flags := []string{"--controls", notSeenControls(t), "--max-unsafe", "12h", "--eval-time", "2026-01-06T00:00:00Z"}
			before, after, all := teamDir(t, tc.before...), teamDir(t, tc.after...), teamDir(t, slices.Concat(tc.before, tc.after)...)
			for name, dir := range map[string]string{"only the new files": after, "all files": all} {
				out, exit := runStave(t, slices.Concat([]string{"diff", before, dir}, flags)...)
				if got := diffAnswer(t, out); got != tc.want || exit != tc.exit {
					t.Errorf("diff, %s: got %q, exit %d; want %q, exit %d", name, got, exit, tc.want, tc.exit)
				}
			}

			apply := func(dir string) string {
				out, _ := runStave(t, slices.Concat([]string{"apply", "--observations", dir, "--include-atomic", "-f", "json"}, flags)...)
				path := filepath.Join(t.TempDir(), "eval.json")
				writeFile(t, path, out)
				return path
			}
			want := strings.NewReplacer("remediated", "resolved", "open", "unchanged").Replace(tc.want)
			if tc.files != "" {
				want = tc.files
			}
			eval, now := apply(before), apply(after)
			out, _ := runStave(t, "diff", eval, now)
			if got := diffAnswer(t, out); got != want {
				t.Errorf("diff of files: got %q, want %q", got, want)
			}
			if got := diffAnswer(t, baselineCheck(t, eval, now)); got != want {
				t.Errorf("baseline check: got %q, want %q", got, want)
			}

			var r struct {
				Findings []struct {
					AssetID  string `json:"asset_id"`
					LastSeen string `json:"asset_last_seen_at"`
				} `json:"findings"`
			}
			if err := json.Unmarshal([]byte(readFile(t, apply(all))), &r); err != nil {
				t.Fatal(err)
			}
			for _, f := range r.Findings {
				if f.AssetID == "x" && f.LastSeen != tc.lastSeen {
					t.Errorf("apply: last seen %q, want %q", f.LastSeen, tc.lastSeen)
				}
			}
		})
	}
}

// baselineCheck saves the findings of the evaluation file before and checks
// those of now against them.
func baselineCheck(t *testing.T, before, now string, flags ...string) []byte {
	t.Helper()
	base := filepath.Join(t.TempDir(), "baseline.json")
	if out, exit := runStave(t, "ci", "baseline", "save", "--in", before, "--out", base); exit != 0 {
		t.Fatalf("baseline save: exit %d %s", exit, out)
	}
	out, _ := runStave(t, append([]string{"ci", "baseline", "check", "--in", now, "--baseline", base}, flags...)...)
	return out
}

// TestBaselineCheckOnlyCallsAFixAFix: a finding is resolved only when the
// asset was seen and the control passes.
func TestBaselineCheckOnlyCallsAFixAFix(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("runs the stave binary")
	}
	apply := func(t *testing.T, assets map[string]string, at string, extra ...string) string {
		t.Helper()
		out, _ := runStave(t, append([]string{"apply", "--observations", teamDir(t, teamFile{"a", at, assets}), "--controls", notSeenControls(t),
			"--max-unsafe", "0s", "--eval-time", "2026-01-06T00:00:00Z", "-f", "json"}, extra...)...)
		path := filepath.Join(t.TempDir(), "eval.json")
		writeFile(t, path, out)
		return path
	}
	open := map[string]string{"x": bucketOpen, "y": bucketShut}
	for _, tc := range []struct {
		name, want string
		now        map[string]string
	}{
		{"fixed", "resolved", map[string]string{"x": bucketShut}},
		{"still open", "unchanged", map[string]string{"x": bucketOpen}},
		{"not seen", "not_seen 2026-01-02T00:00:00Z", map[string]string{"y": bucketShut}},
		{"undecided", "undecided [storage.access.public_read]", map[string]string{"x": bucketNoData}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			out := baselineCheck(t, apply(t, open, "02T00:00", "--include-atomic"), apply(t, tc.now, "05T00:00", "--include-atomic"))
			if got := diffAnswer(t, out); got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
			var r struct {
				Summary map[string]int `json:"summary"`
			}
			if err := json.Unmarshal(out, &r); err != nil {
				t.Fatal(err)
			}
			list, _, _ := strings.Cut(tc.want, " ")
			for _, name := range []string{"resolved", "unchanged", "not_seen", "undecided"} {
				n, ok := r.Summary[name+"_findings"]
				if want := map[bool]int{true: 1}[name == list]; !ok || n != want {
					t.Errorf("summary %s_findings = %d (present %v), want %d", name, n, ok, want)
				}
			}
		})
	}
	t.Run("now without its assets", func(t *testing.T) {
		t.Parallel()
		out := baselineCheck(t, apply(t, open, "02T00:00", "--include-atomic"), apply(t, map[string]string{"y": bucketShut}, "05T00:00"))
		if !strings.Contains(string(out), "--include-atomic") {
			t.Errorf("no note about --include-atomic in\n%s", out)
		}
	})
}

// A baseline saved by an older version doesn't say what its chains were made
// of, so the check can't call one resolved.
func TestBaselineCheckExplainsWhatItCannotTell(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("runs the stave binary")
	}
	fixture, _ := chainFixture(t)
	// Without the control that is always undecided, only the chains can keep the
	// gate from passing.
	if err := os.Remove(filepath.Join(fixture, "controls", "CTL.TEST.UNREAD.001.yaml")); err != nil {
		t.Fatal(err)
	}
	apply := func(dir string) string {
		out, _ := runStave(t, "apply", "--observations", dir, "--controls", filepath.Join(fixture, "controls"),
			"--max-unsafe", "12h", "--eval-time", "2026-01-06T00:00:00Z", "--include-atomic", "-f", "json")
		path := filepath.Join(t.TempDir(), "eval.json")
		writeFile(t, path, out)
		return path
	}
	before, closed, _ := chainDays(t, fixture, "closed", `"unauth_role_has_s3":true`, `"unauth_role_has_s3":false`)
	base := filepath.Join(t.TempDir(), "baseline.json")
	runStave(t, "ci", "baseline", "save", "--in", apply(before), "--out", base)
	const note = "doesn't say which controls the chain was made of"
	if out, _ := runStave(t, "ci", "baseline", "check", "--in", apply(closed), "--baseline", base); strings.Contains(string(out), note) {
		t.Errorf("a chain of a new baseline isn't resolved:\n%s", out)
	}
	var saved map[string]any
	if err := json.Unmarshal([]byte(readFile(t, base)), &saved); err != nil {
		t.Fatal(err)
	}
	delete(saved, "chain_rules")
	findings, _ := saved["findings"].([]any)
	for _, f := range findings {
		entry, _ := f.(map[string]any)
		delete(entry, "assets")
		delete(entry, "controls_failing")
	}
	data, err := json.Marshal(saved)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, base, data)
	if out, _ := runStave(t, "ci", "baseline", "check", "--in", apply(closed), "--baseline", base); !strings.Contains(string(out), note) {
		t.Errorf("a chain of an old baseline isn't undecided:\n%s", out)
	}
	if out, exit := runStave(t, "ci", "gate", "--policy", "fail_on_new_violation", "--in", apply(closed), "--baseline", base); exit != 5 || !strings.Contains(string(out), "2 baseline chains undecided") {
		t.Errorf("the gate passes the undecided chain: exit %d\n%s", exit, out)
	}
}

// ci baseline check and stave diff on two evaluation files make the same
// comparison, so they end with the same code.
func TestComparisonExitCodes(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("runs the stave binary")
	}
	apply := func(t *testing.T, assets map[string]string, at string) string {
		t.Helper()
		out, _ := runStave(t, "apply", "--observations", teamDir(t, teamFile{"a", at, assets}), "--controls", notSeenControls(t),
			"--max-unsafe", "0s", "--eval-time", "2026-01-06T00:00:00Z", "-f", "json", "--include-atomic")
		path := filepath.Join(t.TempDir(), "eval.json")
		writeFile(t, path, out)
		return path
	}
	before := apply(t, map[string]string{"x": bucketOpen}, "02T00:00")
	base := filepath.Join(t.TempDir(), "baseline.json")
	if out, exit := runStave(t, "ci", "baseline", "save", "--in", before, "--out", base); exit != 0 {
		t.Fatalf("baseline save: exit %d %s", exit, out)
	}
	for _, tc := range []struct {
		name string
		now  map[string]string
		want int
	}{
		{"fixed", map[string]string{"x": bucketShut}, 0},
		{"still open", map[string]string{"x": bucketOpen}, 0},
		{"not seen", map[string]string{"y": bucketShut}, 5},
		{"undecided", map[string]string{"x": bucketNoData}, 5},
		{"another asset is undecided", map[string]string{"x": bucketShut, "y": bucketNoData}, 5},
		{"new", map[string]string{"x": bucketOpen, "y": bucketOpen}, 3},
		{"new and one not seen", map[string]string{"y": bucketOpen}, 3},
		{"new and one undecided", map[string]string{"x": bucketNoData, "y": bucketOpen}, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			now := apply(t, tc.now, "05T00:00")
			if out, exit := runStave(t, "ci", "gate", "--policy", "fail_on_new_violation", "--in", now, "--baseline", base); exit != tc.want {
				t.Errorf("gate: exit %d, want %d\n%s", exit, tc.want, out)
			}
			for _, args := range [][]string{
				{"ci", "baseline", "check", "--in", now, "--baseline", base},
				{"diff", before, now},
			} {
				if out, exit := runStave(t, args...); exit != tc.want {
					t.Errorf("%v: exit %d, want %d\n%s", args[:2], exit, tc.want, out)
				}
				if out, exit := runStave(t, append(args, "--fail-on-new=false")...); exit != 0 {
					t.Errorf("%v --fail-on-new=false: exit %d, want 0\n%s", args[:2], exit, out)
				}
			}
		})
	}
}
