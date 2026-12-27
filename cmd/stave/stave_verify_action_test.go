package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

const actionDir = "../../.github/actions/stave-verify"

// TestStaveVerifyAction runs the GitHub Action's evaluation script with the
// real binary, once per exit code of stave apply.
func TestStaveVerifyAction(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("runs the stave binary")
	}
	const control = `dsl_version: ctrl.v1
id: CTL.TEST.PUBLIC.001
name: No public read
description: Test control.
domain: exposure
severity: high
classification: state_assertion
type: unsafe_state
applicable_asset_types: [aws_s3_bucket]
unsafe_predicate:
  all:
    - field: properties.storage.access.public_read
      op: eq
      value: true
`
	bucket := func(id, access string) string {
		return `{"id":"` + id + `","type":"aws_s3_bucket","vendor":"aws","properties":{"storage":{"kind":"bucket","access":{` + access + `}}}}`
	}
	public, private, unread := bucket("open", `"public_read":true`), bucket("closed", `"public_read":false`), bucket("unread", "")

	for name, tc := range map[string]struct {
		assets, now string
		exit        int
		outputs     []string
		comment     []string
		notComment  string
	}{
		"exit 0": {
			assets: private, exit: 0,
			outputs: []string{"status=pass", "finding-count=0", "undecided-count=0"},
			comment: []string{"no findings", "All evaluated controls passed"},
		},
		"exit 3": {
			assets: public, exit: 0,
			outputs: []string{"status=fail", "finding-count=1", "undecided-count=0"},
			comment: []string{"1 finding", "CTL.TEST.PUBLIC.001"}, notComment: "undecided",
		},
		"exit 3 with undecided controls": {
			assets: public + "," + unread, exit: 0,
			outputs: []string{"status=fail", "finding-count=1", "undecided-count=1"},
			comment: []string{"1 finding", "1 control is undecided"},
		},
		"exit 5": {
			assets: unread, exit: 0,
			outputs: []string{"status=undecided", "finding-count=0", "undecided-count=1"},
			comment: []string{"undecided", "1 control is undecided"}, notComment: "passed",
		},
		"exit 2": {assets: private, now: "yesterday", exit: 2},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			for _, d := range []string{"obs", "controls"} {
				if err := os.Mkdir(filepath.Join(dir, d), 0o750); err != nil {
					t.Fatal(err)
				}
			}
			writeFile(t, filepath.Join(dir, "controls", "c.yaml"), []byte(control))
			writeFile(t, filepath.Join(dir, "obs", "a.json"), []byte(
				`{"schema_version":"obs.v0.1","captured_at":"2026-01-01T00:00:00Z","source":"deployed","assets":[`+tc.assets+`]}`))
			now := tc.now
			if now == "" {
				now = "2026-01-02T00:00:00Z"
			}
			output := filepath.Join(dir, "output")
			c := exec.CommandContext(t.Context(), "bash", filepath.Join(actionDir, "evaluate.sh"))
			c.Env = append(os.Environ(), "STAVE=stave", "ACTION_PATH="+actionDir, "RUNNER_TEMP="+dir, "GITHUB_OUTPUT="+output,
				"INPUT_SNAPSHOT_PATH="+filepath.Join(dir, "obs"), "INPUT_CONTROLS="+filepath.Join(dir, "controls"),
				"INPUT_PACK=", "INPUT_NOW="+now, "INPUT_SARIF=true")
			log, _ := c.CombinedOutput()
			if got := c.ProcessState.ExitCode(); got != tc.exit {
				t.Fatalf("exit %d, want %d:\n%s", got, tc.exit, log)
			}
			if tc.exit != 0 {
				if !strings.Contains(string(log), "stave apply failed (exit 2)") {
					t.Errorf("the log doesn't give the error:\n%s", log)
				}
				return
			}
			got := readFile(t, output)
			for _, want := range tc.outputs {
				if !strings.Contains(got, want+"\n") {
					t.Errorf("outputs lack %q:\n%s", want, got)
				}
			}
			comment := readFile(t, filepath.Join(dir, "stave-comment.md"))
			for _, want := range tc.comment {
				if !strings.Contains(comment, want) {
					t.Errorf("comment lacks %q:\n%s", want, comment)
				}
			}
			if tc.notComment != "" && strings.Contains(comment, tc.notComment) {
				t.Errorf("comment contains %q:\n%s", tc.notComment, comment)
			}
			if !strings.Contains(readFile(t, filepath.Join(dir, "stave.sarif")), `"2.1.0"`) {
				t.Error("no SARIF report")
			}
		})
	}
}

// Findings in a chain are left out of the default JSON. The action once
// counted those reports as a pass.
func TestStaveVerifyActionCountsChainFindings(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("runs the stave binary")
	}
	dir := t.TempDir()
	output := filepath.Join(dir, "output")
	c := exec.CommandContext(t.Context(), "bash", filepath.Join(actionDir, "evaluate.sh"))
	c.Env = append(os.Environ(), "STAVE=stave", "ACTION_PATH="+actionDir, "RUNNER_TEMP="+dir, "GITHUB_OUTPUT="+output,
		"INPUT_SNAPSHOT_PATH="+filepath.Join(sanitizeFixture, "obs"), "INPUT_CONTROLS=", "INPUT_PACK=", "INPUT_NOW=2026-01-15T00:00:00Z", "INPUT_SARIF=false")
	if log, err := c.CombinedOutput(); err != nil {
		t.Fatalf("%v:\n%s", err, log)
	}
	if got := readFile(t, output); !strings.Contains(got, "status=fail\n") || strings.Contains(got, "finding-count=0\n") {
		t.Errorf("a snapshot with attack chains must fail:\n%s", got)
	}
}

// TestStaveVerifyActionGate runs the action's last step, which decides
// whether the check fails.
func TestStaveVerifyActionGate(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		status, undecided               string
		strict, failOnUndecided, failed bool
	}{
		{"pass", "0", true, true, false},
		{"pass", "2", true, false, false},
		{"pass", "2", true, true, true},
		{"undecided", "2", true, false, false},
		{"undecided", "2", true, true, true},
		{"undecided", "2", false, true, true},
		{"undecided", "0", true, true, true}, // assets that no control covers
		{"fail", "0", true, false, true},
		{"fail", "0", false, true, false},
		{"fail", "2", false, false, false},
		{"fail", "2", false, true, true},
	} {
		t.Run(fmt.Sprintf("%+v", tc), func(t *testing.T) {
			t.Parallel()
			c := exec.CommandContext(t.Context(), "bash", filepath.Join(actionDir, "enforce.sh"))
			c.Env = append(os.Environ(), "STATUS="+tc.status, "FINDING_COUNT=1", "UNDECIDED_COUNT="+tc.undecided,
				fmt.Sprintf("INPUT_STRICT=%t", tc.strict), fmt.Sprintf("INPUT_FAIL_ON_UNDECIDED=%t", tc.failOnUndecided))
			out, _ := c.CombinedOutput()
			want := 0
			if tc.failed {
				want = 1
			}
			if got := c.ProcessState.ExitCode(); got != want {
				t.Errorf("exit %d, want %d:\n%s", got, want, out)
			}
			if tc.failed != strings.Contains(string(out), "::error::") {
				t.Errorf("a failure, and only a failure, prints an error:\n%s", out)
			}
		})
	}
	action := readFile(t, filepath.Join(actionDir, "action.yml"))
	if !regexp.MustCompile(`(?s)\n  fail-on-undecided:\n.{0,300}?default: "false"`).MatchString(action) || !strings.Contains(action, "enforce.sh") {
		t.Error("action.yml must have fail-on-undecided, off by default, and run enforce.sh")
	}
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}
