package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const publicReadControl = `dsl_version: ctrl.v1
id: CTL.TEST.PUBLIC.001
name: No public read
description: Test.
domain: exposure
severity: high
classification: state_assertion
type: unsafe_duration
applicable_asset_types: [aws_s3_bucket]
params: {}
unsafe_predicate:
  all:
    - field: properties.storage.access.public_read
      op: eq
      value: true
`

// obsDir writes one snapshot per entry of days, on that day of January 2026.
// The entry maps an asset to its properties.
func obsDir(t *testing.T, days map[int]map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for day, assets := range days {
		var list []string
		for id, props := range assets {
			list = append(list, fmt.Sprintf(`{"id":%q,"type":"aws_s3_bucket","vendor":"aws","properties":%s}`, id, props))
		}
		slices.Sort(list)
		writeFile(t, filepath.Join(dir, fmt.Sprintf("%d.json", day)), fmt.Appendf(nil,
			`{"schema_version":"obs.v0.1","captured_at":"2026-01-%02dT00:00:00Z","source":"deployed","assets":[%s]}`, day, strings.Join(list, ",")))
	}
	return dir
}

const (
	bucketOpen   = `{"storage":{"kind":"bucket","access":{"public_read":true}}}`
	bucketShut   = `{"storage":{"kind":"bucket","access":{"public_read":false}}}`
	bucketNoData = `{"storage":{"kind":"bucket"}}`
)

// diffAnswer says in which list of a comparison bucket "x" is.
func diffAnswer(t *testing.T, out []byte) string {
	t.Helper()
	var report map[string]any
	if err := json.Unmarshal(out, &report); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	var in []string
	for name, v := range report {
		list, _ := v.([]any)
		for _, e := range list {
			entry, _ := e.(map[string]any)
			if entry["asset_id"] != "x" {
				continue
			}
			if seen, ok := entry["last_seen_at"]; ok {
				name += fmt.Sprint(" ", seen)
			}
			if missing, ok := entry["missing_fields"]; ok {
				name += fmt.Sprint(" ", missing)
			}
			in = append(in, name)
		}
	}
	slices.Sort(in)
	return strings.Join(in, ", ")
}

func notSeenControls(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "CTL.TEST.PUBLIC.001.yaml"), []byte(publicReadControl))
	return dir
}

// TestDiffOnlyCallsAFixAFix compares two folders. A finding is remediated only
// when the newest snapshot shows the asset and the control passes on it, and
// the answer is the same with and without the old files in the after folder.
func TestDiffOnlyCallsAFixAFix(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("runs the stave binary")
	}
	type days = map[int]map[string]string
	old := days{1: {"x": bucketOpen, "y": bucketShut}, 2: {"x": bucketOpen, "y": bucketShut}}
	for _, tc := range []struct {
		name   string
		newest map[string]string
		want   string
		exit   int
	}{
		{"fixed", map[string]string{"x": bucketShut, "y": bucketShut}, "remediated", 0},
		{"still open", map[string]string{"x": bucketOpen, "y": bucketShut}, "open", 3},
		{"not seen", map[string]string{"y": bucketShut}, "not_seen 2026-01-02T00:00:00Z", 5},
		{"undecided", map[string]string{"x": bucketNoData, "y": bucketShut}, "undecided [storage.access.public_read]", 5},
		{"not seen and another opened", map[string]string{"y": bucketOpen}, "not_seen 2026-01-02T00:00:00Z", 3},
	} {
		for name, after := range map[string]days{
			"only the new file": {5: tc.newest},
			"one old file":      {1: old[1], 5: tc.newest},
			"all old files":     {1: old[1], 2: old[2], 5: tc.newest},
		} {
			t.Run(tc.name+"/"+name, func(t *testing.T) {
				t.Parallel()
				out, exit := runStave(t, "diff", obsDir(t, old), obsDir(t, after),
					"--controls", notSeenControls(t), "--max-unsafe", "12h", "--eval-time", "2026-01-06T00:00:00Z")
				if got := diffAnswer(t, out); got != tc.want || exit != tc.exit {
					t.Errorf("got %q, exit %d; want %q, exit %d", got, exit, tc.want, tc.exit)
				}
			})
		}
	}
}

// A control that fails again, but not yet for longer than --max-unsafe, is not
// a violation yet. It isn't a fix either.
func TestDiffFailingWithinTheLimitIsNotRemediated(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("runs the stave binary")
	}
	type days = map[int]map[string]string
	before := days{1: {"x": bucketOpen}, 2: {"x": bucketOpen}}
	after := days{3: {"x": bucketShut}, 6: {"x": bucketOpen}}
	args := []string{"--controls", notSeenControls(t), "--max-unsafe", "12h", "--eval-time", "2026-01-06T01:00:00Z"}
	out, exit := runStave(t, append([]string{"diff", obsDir(t, before), obsDir(t, after)}, args...)...)
	if got := diffAnswer(t, out); got != "open" || exit != 3 {
		t.Errorf("folders: got %q, exit %d; want open, exit 3", got, exit)
	}
	var files []string
	for _, d := range []days{before, after} {
		out, _ := runStave(t, append([]string{"apply", "--observations", obsDir(t, d), "--include-atomic", "-f", "json"}, args...)...)
		files = append(files, filepath.Join(t.TempDir(), "eval.json"))
		writeFile(t, files[len(files)-1], out)
	}
	out, _ = runStave(t, "diff", files[0], files[1])
	if got := diffAnswer(t, out); got != "unchanged" {
		t.Errorf("files: got %q, want unchanged", got)
	}
}

// TestDiffFilesOnlyCallsAFixAFix is the same for two evaluation files.
func TestDiffFilesOnlyCallsAFixAFix(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("runs the stave binary")
	}
	type days = map[int]map[string]string
	old := days{1: {"x": bucketOpen, "y": bucketShut}, 2: {"x": bucketOpen, "y": bucketShut}}
	apply := func(t *testing.T, d days, extra ...string) string {
		t.Helper()
		out, _ := runStave(t, append([]string{"apply", "--observations", obsDir(t, d), "--controls", notSeenControls(t),
			"--max-unsafe", "12h", "--eval-time", "2026-01-06T00:00:00Z", "-f", "json"}, extra...)...)
		path := filepath.Join(t.TempDir(), "eval.json")
		if err := os.WriteFile(path, out, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	for _, tc := range []struct {
		name  string
		after days
		want  string
	}{
		{"fixed", days{5: {"x": bucketShut}}, "resolved"},
		{"still open", days{5: {"x": bucketOpen}}, "unchanged"},
		{"not seen only the new file", days{5: {"y": bucketShut}}, "not_seen 2026-01-02T00:00:00Z"},
		{"not seen all files", days{1: old[1], 2: old[2], 5: {"y": bucketShut}}, "not_seen 2026-01-02T00:00:00Z"},
		{"undecided", days{5: {"x": bucketNoData}}, "undecided [storage.access.public_read]"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			// The exit codes are in TestComparisonExitCodes.
			out, _ := runStave(t, "diff", apply(t, old, "--include-atomic"), apply(t, tc.after, "--include-atomic"))
			if got := diffAnswer(t, out); got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
	// A file that doesn't list its assets can't tell a fix from a missing
	// asset, so the comparison says so.
	t.Run("after file without its assets", func(t *testing.T) {
		t.Parallel()
		out, _ := runStave(t, "diff", apply(t, old, "--include-atomic"), apply(t, days{5: {"y": bucketShut}}))
		if !strings.Contains(string(out), "--include-atomic") {
			t.Errorf("no note about --include-atomic in\n%s", out)
		}
	})
}

// chainDays writes the chain fixture on January 1 and 2, and on January 5
// without the assets in gone and with edit applied. It returns the folders with
// the old files, only the new file and all files.
func chainDays(t *testing.T, fixture, newest, edit, by string, gone ...string) (before, after, all string) {
	t.Helper()
	write := func(from string, day int, change bool, dirs ...string) {
		text := strings.ReplaceAll(readFile(t, filepath.Join(fixture, from, "a.json")), "2026-01-01", fmt.Sprintf("2026-01-%02d", day))
		if change && edit != "" {
			if !strings.Contains(text, edit) {
				t.Fatalf("no %s in the fixture", edit)
			}
			text = strings.ReplaceAll(text, edit, by)
		}
		var snap map[string]any
		if err := json.Unmarshal([]byte(text), &snap); err != nil {
			t.Fatal(err)
		}
		if change {
			assets, _ := snap["assets"].([]any)
			snap["assets"] = slices.DeleteFunc(assets, func(a any) bool {
				asset, _ := a.(map[string]any)
				id, _ := asset["id"].(string)
				return slices.Contains(gone, id)
			})
		}
		data, err := json.Marshal(snap)
		if err != nil {
			t.Fatal(err)
		}
		for _, dir := range dirs {
			writeFile(t, filepath.Join(dir, fmt.Sprintf("%d.json", day)), data)
		}
	}
	before, after, all = t.TempDir(), t.TempDir(), t.TempDir()
	write("open", 1, false, before, all)
	write("open", 2, false, before, all)
	write(newest, 5, true, after, all)
	return before, after, all
}

// TestDiffOnlyCallsAClosedChainClosed: a chain is closed only when the newest
// snapshot shows that its controls pass.
func TestDiffOnlyCallsAClosedChainClosed(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("runs the stave binary")
	}
	fixture, _ := chainFixture(t)
	controls := filepath.Join(fixture, "controls")
	for _, tc := range []struct {
		name, newest, edit, by string
		gone                   []string
		list                   string
		exit                   int
	}{
		{name: "closed", newest: "closed", edit: `"unauth_role_has_s3":true`, by: `"unauth_role_has_s3":false`, list: "closed_chains", exit: 0},
		{name: "open", newest: "open", list: "open_chains", exit: 3},
		{name: "not seen", newest: "open", gone: []string{"arn:aws:s3:::box", "pool"}, list: "not_seen_chains", exit: 5},
		{name: "undecided", newest: "closed", edit: `,"tags":{"data-classification":"public"}`, list: "undecided_chains", exit: 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			before, after, all := chainDays(t, fixture, tc.newest, tc.edit, tc.by, tc.gone...)
			for name, dir := range map[string]string{"new file": after, "all files": all} {
				out, exit := runStave(t, "diff", before, dir, "--controls", controls, "--max-unsafe", "12h", "--eval-time", "2026-01-06T00:00:00Z")
				var r map[string]json.RawMessage
				if err := json.Unmarshal(out, &r); err != nil {
					t.Fatal(err)
				}
				var in []string
				for _, list := range []string{"closed_chains", "new_chains", "not_seen_chains", "open_chains", "undecided_chains"} {
					if r[list] != nil {
						in = append(in, list)
					}
				}
				if got := strings.Join(in, ","); got != tc.list || exit != tc.exit {
					t.Errorf("%s: chains in %q, exit %d; want %q, exit %d\n%s", name, got, exit, tc.list, tc.exit, out)
				}
			}

			// The same answer from two evaluation files.
			want := map[string]string{"closed_chains": "resolved", "open_chains": "unchanged", "not_seen_chains": "not_seen", "undecided_chains": "undecided"}[tc.list]
			files := map[string]string{}
			for name, dir := range map[string]string{"before": before, "new file": after, "all files": all} {
				out, _ := runStave(t, "apply", "--observations", dir, "--controls", controls, "--max-unsafe", "12h", "--eval-time", "2026-01-06T00:00:00Z", "--include-atomic", "-f", "json")
				files[name] = filepath.Join(t.TempDir(), "eval.json")
				writeFile(t, files[name], out)
			}
			base := filepath.Join(t.TempDir(), "baseline.json")
			runStave(t, "ci", "baseline", "save", "--in", files["before"], "--out", base)
			for _, name := range []string{"new file", "all files"} {
				_, check := runStave(t, "ci", "baseline", "check", "--in", files[name], "--baseline", base)
				if out, gate := runStave(t, "ci", "gate", "--policy", "fail_on_new_violation", "--in", files[name], "--baseline", base); gate != check {
					t.Errorf("%s: the gate ends with %d, baseline check with %d\n%s", name, gate, check, out)
				}
				diff, _ := runStave(t, "diff", files["before"], files[name])
				for command, out := range map[string][]byte{"diff": diff, "baseline check": baselineCheck(t, files["before"], files[name])} {
					var r map[string]any
					if err := json.Unmarshal(out, &r); err != nil {
						t.Fatal(err)
					}
					chains := 0
					for list, v := range r {
						entries, _ := v.([]any)
						for _, e := range entries {
							entry, _ := e.(map[string]any)
							if entry["chain"] == nil {
								continue
							}
							chains++
							if list != want {
								t.Errorf("%s of files, %s: chain %v is in %q, want %q", command, name, entry["chain"], list, want)
							}
						}
					}
					if chains == 0 {
						t.Errorf("%s of files, %s: no chain in\n%s", command, name, out)
					}
				}
			}
		})
	}
}

// A chain that stopped firing only because the field that links its resources
// is missing now isn't fixed. One whose controls pass is, even when the field is
// missing too.
func TestDiffLostLinkIsNotAFix(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("runs the stave binary")
	}
	const (
		ebs     = "ebs_data_exposure_chain"
		rag     = "bedrock_rag_phi_exposure"
		account = `,"account_id":"111122223333"`
		alarm   = `{"id":"a","type":"aws_ec2_account","vendor":"aws","properties":{"compute":{"kind":"ec2_account","ebs":{"alarm_snapshot_public":%v}}%s}}`
		disk    = `{"id":"s","type":"aws_ebs_snapshot","vendor":"aws","properties":{"compute":{"kind":"ebs_snapshot","ebs":{"snapshot_shared":%v,"snapshot_encrypted":false}}%s}}`
		other   = `{"id":"a2","type":"aws_ec2_account","vendor":"aws","properties":{"compute":{"kind":"ec2_account","ebs":{"alarm_snapshot_public":false}}}},{"id":"s2","type":"aws_ebs_snapshot","vendor":"aws","properties":{"compute":{"kind":"ebs_snapshot","ebs":{"snapshot_shared":true,"snapshot_encrypted":false}}}}`
		kb      = `{"id":"kb","type":"aws_bedrock_knowledge_base","vendor":"aws","properties":{"ai":{"kind":"bedrock_knowledge_base","knowledge_base":{%s}}}}`
		bucket  = `{"id":"arn:aws:s3:::box","type":"aws_s3_bucket","vendor":"aws","properties":{"storage":{"kind":"bucket","tags":{"data-classification":%q}}}}`
	)
	controls := t.TempDir()
	for _, path := range []string{"bedrock/knowledgebase/CTL.BEDROCK.KB.MARKER.INDEXES.001", "s3/marker/CTL.S3.MARKER.PHI.001"} {
		writeFile(t, filepath.Join(controls, filepath.Base(path)+".yaml"), []byte(readFile(t, filepath.Join("../../internal/controls", path+".yaml"))))
	}
	for _, id := range []string{"CTL.EC2.EBS.ALARM.SNAPSHOTPUBLIC.001", "CTL.EC2.EBS.SNAPSHOT.UNENCRYPTED.SHARED.001"} {
		found, err := filepath.Glob("../../internal/controls/[a-z]*/*/" + id + ".yaml")
		if err != nil || len(found) == 0 {
			t.Fatalf("%s: %v %v", id, found, err)
		}
		writeFile(t, filepath.Join(controls, id+".yaml"), []byte(readFile(t, found[0])))
	}
	ebsBefore := fmt.Sprintf(alarm, false, account) + "," + fmt.Sprintf(disk, true, account)
	link := `"target_bucket_arn":"arn:aws:s3:::box"`
	for _, tc := range []struct{ name, chain, before, after, list, missing string }{
		{"account_id gone", ebs, ebsBefore, fmt.Sprintf(alarm, false, "") + "," + fmt.Sprintf(disk, true, ""), "undecided", "account_id"},
		{"account_id gone on one", ebs, ebsBefore, fmt.Sprintf(alarm, false, account) + "," + fmt.Sprintf(disk, true, ""), "undecided", "account_id"},
		{"account_id gone, and fixed", ebs, ebsBefore, fmt.Sprintf(alarm, true, "") + "," + fmt.Sprintf(disk, false, ""), "closed", ""},
		{"one fixed, others lack account_id", ebs, ebsBefore, fmt.Sprintf(alarm, true, account) + "," + fmt.Sprintf(disk, true, account) + "," + other, "closed", ""},
		{"scope_field gone", rag, fmt.Sprintf(kb, link) + "," + fmt.Sprintf(bucket, "phi"), fmt.Sprintf(kb, `"name":"kb"`) + "," + fmt.Sprintf(bucket, "phi"), "undecided", "ai.knowledge_base.target_bucket_arn"},
		{"fixed", rag, fmt.Sprintf(kb, link) + "," + fmt.Sprintf(bucket, "phi"), fmt.Sprintf(kb, link) + "," + fmt.Sprintf(bucket, "public"), "closed", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			args := []string{"--controls", controls, "--max-unsafe", "12h", "--eval-time", "2026-01-06T00:00:00Z"}
			dirs, files := map[string]string{}, map[string]string{}
			for i, assets := range []string{tc.before, tc.after} {
				name := []string{"before", "after"}[i]
				dirs[name] = t.TempDir()
				writeFile(t, filepath.Join(dirs[name], "a.json"), fmt.Appendf(nil,
					`{"schema_version":"obs.v0.1","captured_at":"2026-01-0%dT00:00:00Z","source":"deployed","assets":[%s]}`, 1+i*4, assets))
				out, _ := runStave(t, append([]string{"apply", "--observations", dirs[name], "--include-atomic", "-f", "json"}, args...)...)
				files[name] = filepath.Join(t.TempDir(), "eval.json")
				writeFile(t, files[name], out)
			}
			// It says in which list the chain is.
			answer := func(out []byte) string {
				var r map[string]any
				if err := json.Unmarshal(out, &r); err != nil {
					t.Fatalf("%v\n%s", err, out)
				}
				var in []string
				for name, v := range r {
					list, _ := v.([]any)
					for _, e := range list {
						if entry, _ := e.(map[string]any); entry["chain"] == tc.chain {
							if fields := entry["missing_fields"]; fields != nil {
								name += " " + strings.Trim(fmt.Sprint(fields), "[]")
							}
							in = append(in, name)
						}
					}
				}
				return strings.Join(in, ", ")
			}
			folders, _ := runStave(t, append([]string{"diff", dirs["before"], dirs["after"]}, args...)...)
			compared, _ := runStave(t, "diff", files["before"], files["after"])
			fileList := map[string]string{"closed": "resolved", "undecided": "undecided"}[tc.list]
			for name, c := range map[string][2]string{
				"folders":        {answer(folders), tc.list + "_chains"},
				"files":          {answer(compared), fileList},
				"baseline check": {answer(baselineCheck(t, files["before"], files["after"])), fileList},
			} {
				if want := strings.TrimSpace(c[1] + " " + tc.missing); c[0] != want {
					t.Errorf("%s: %q, want %q", name, c[0], want)
				}
			}
		})
	}
}

// TestApplyShowsWhenAnAssetWasLastSeen: apply keeps an asset that is missing
// from the newest file, and every format says when it was last seen.
func TestApplyShowsWhenAnAssetWasLastSeen(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("runs the stave binary")
	}
	const box = "arn:aws:s3:::box"
	fixture, _ := chainFixture(t)
	_, _, dir := chainDays(t, fixture, "open", "", "", box)
	apply := []string{"apply", "--observations", dir, "--controls", filepath.Join(fixture, "controls"), "--max-unsafe", "12h", "--eval-time", "2026-01-06T00:00:00Z"}
	const at = "2026-01-02T00:00:00Z"
	for name, args := range map[string][]string{
		"text":         {"--include-atomic"},
		"text verbose": {"--include-atomic", "-v"},
		"text chains":  nil,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			out, _ := runStave(t, slices.Concat(apply, args)...)
			if !strings.Contains(string(out), "Last seen "+at+", not in the newest snapshot") {
				t.Errorf("text does not say when the bucket was last seen:\n%s", out)
			}
		})
	}
	t.Run("json", func(t *testing.T) {
		t.Parallel()
		out, _ := runStave(t, slices.Concat(apply, []string{"--include-atomic", "-f", "json"})...)
		var r struct {
			Findings []struct {
				AssetID  string `json:"asset_id"`
				LastSeen string `json:"asset_last_seen_at"`
			} `json:"findings"`
			Chains []struct {
				AssetID string `json:"asset_id"`
				Unseen  []struct {
					AssetID  string `json:"asset_id"`
					LastSeen string `json:"last_seen_at"`
				} `json:"unseen_assets"`
			} `json:"chain_findings"`
		}
		if err := json.Unmarshal(out, &r); err != nil {
			t.Fatal(err)
		}
		if len(r.Findings) == 0 || len(r.Chains) == 0 {
			t.Fatalf("%d findings, %d chains; want both", len(r.Findings), len(r.Chains))
		}
		want := map[string]string{box: at}
		for _, f := range r.Findings {
			if f.LastSeen != want[f.AssetID] {
				t.Errorf("finding on %s: last seen %q, want %q", f.AssetID, f.LastSeen, want[f.AssetID])
			}
		}
		for _, c := range r.Chains {
			got := ""
			for _, u := range c.Unseen {
				got += u.AssetID + u.LastSeen
			}
			if got != box+at {
				t.Errorf("chain on %s: unseen assets %q", c.AssetID, got)
			}
		}
	})
	t.Run("sarif", func(t *testing.T) {
		t.Parallel()
		out, _ := runStave(t, slices.Concat(apply, []string{"--include-atomic", "-f", "sarif"})...)
		for _, key := range []string{`"stave/asset_last_seen_at": "` + at, `"stave/unseen_assets"`} {
			if !strings.Contains(string(out), key) {
				t.Errorf("no %s in the SARIF", key)
			}
		}
	})
}
