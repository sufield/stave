package main

import (
	"archive/tar"
	"bytes"
	"cmp"
	"compress/gzip"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

const actionDir = "../../.github/actions/stave-verify"

const actionTestControl = `dsl_version: ctrl.v1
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

// TestStaveVerifyAction runs the GitHub Action's evaluation script with the
// real binary, once per exit code of stave apply.
func TestStaveVerifyAction(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("runs the stave binary")
	}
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
			comment: []string{"no findings", "All evaluated controls passed", "Only the controls in `controls` ran"},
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
			writeFile(t, filepath.Join(dir, "controls", "c.yaml"), []byte(actionTestControl))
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
			comment := readFile(t, filepath.Join(dir, "stave-verify", "stave-comment.md"))
			for _, want := range tc.comment {
				if !strings.Contains(comment, want) {
					t.Errorf("comment lacks %q:\n%s", want, comment)
				}
			}
			if tc.notComment != "" && strings.Contains(comment, tc.notComment) {
				t.Errorf("comment contains %q:\n%s", tc.notComment, comment)
			}
			if !strings.Contains(readFile(t, filepath.Join(dir, "stave-verify", "stave.sarif")), `"2.1.0"`) {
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

// A SARIF run that fails must not leave the Security tab empty without a word,
// or with half a report.
func TestStaveVerifyActionSaysThatSARIFFailed(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("runs the stave binary")
	}
	stave, err := exec.LookPath("stave")
	if err != nil {
		t.Fatal(err)
	}
	for name, sarif := range map[string]string{
		"error":           "echo 'disk is full' >&2; exit 4",
		"half a report":   "echo '{\"runs\":['; echo 'disk is full' >&2; exit 4",
		"empty, no error": "echo 'disk is full' >&2; exit 0",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			fake := filepath.Join(dir, "stave.sh")
			script := "#!/bin/sh\ncase \"$*\" in *sarif*) " + sarif + ";; esac\nexec '" + stave + "' \"$@\"\n"
			if err := os.WriteFile(fake, []byte(script), 0o700); err != nil { //nolint:gosec // it must be executable.
				t.Fatal(err)
			}
			output := filepath.Join(dir, "output")
			c := exec.CommandContext(t.Context(), "bash", filepath.Join(actionDir, "evaluate.sh"))
			c.Env = append(os.Environ(), "STAVE="+fake, "ACTION_PATH="+actionDir, "RUNNER_TEMP="+dir, "GITHUB_OUTPUT="+output,
				"INPUT_SNAPSHOT_PATH="+filepath.Join(sanitizeFixture, "obs"), "INPUT_CONTROLS=", "INPUT_PACK=", "INPUT_NOW=2026-01-15T00:00:00Z", "INPUT_SARIF=true")
			log, err := c.CombinedOutput()
			if err == nil || !strings.Contains(string(log), "--format sarif failed") || !strings.Contains(string(log), "disk is full") {
				t.Errorf("error %v, want a failure that names the SARIF run and its error:\n%s", err, log)
			}
			if out, err := os.ReadFile(output); err == nil && strings.Contains(string(out), "sarif-file=") {
				t.Errorf("a broken report is offered for upload:\n%s", out)
			}
		})
	}
}

// The tests of the comment are in Python, like the comment.
func TestStaveVerifyActionComment(t *testing.T) {
	t.Parallel()
	c := exec.CommandContext(t.Context(), "python3", "-B", "test_stave_pr_report.py")
	c.Dir = actionDir
	if out, err := c.CombinedOutput(); err != nil {
		t.Errorf("%v:\n%s", err, out)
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

// TestStaveVerifyActionCleansUp runs the steps of action.yml in their order,
// as GitHub does, and looks at what stays on the runner.
func TestStaveVerifyActionCleansUp(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("runs the stave binary")
	}
	var action struct {
		Runs struct {
			Steps []struct {
				Name, ID, If, Uses, Run string
				Env, With               map[string]string
			}
		}
	}
	if err := yaml.Unmarshal([]byte(readFile(t, filepath.Join(actionDir, "action.yml"))), &action); err != nil {
		t.Fatal(err)
	}
	actionPath, err := filepath.Abs(actionDir)
	if err != nil {
		t.Fatal(err)
	}
	expression := regexp.MustCompile(`\$\{\{\s*(.*?)\s*\}\}`)

	for name, tc := range map[string]struct {
		snapshot, now string
		wantFailed    string // the step that fails
	}{
		"the gate passes":       {snapshot: "private", now: "2026-01-02T00:00:00Z"},
		"the gate fails":        {snapshot: "public", now: "2026-01-02T00:00:00Z", wantFailed: "Enforce gate"},
		"the evaluation breaks": {snapshot: "private", now: "yesterday", wantFailed: "Evaluate"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			// Everything that the action could write to: the runner's temporary
			// folder, the system's, and the home folder with Stave's cache.
			left := []string{filepath.Join(dir, "runner"), filepath.Join(dir, "tmp"), filepath.Join(dir, "home")}
			for _, d := range append([]string{filepath.Join(dir, "obs"), filepath.Join(dir, "controls")}, left...) {
				if err := os.Mkdir(d, 0o750); err != nil {
					t.Fatal(err)
				}
			}
			writeFile(t, filepath.Join(dir, "runner", "other.txt"), []byte("another step's file"))
			access := map[string]string{"private": "false", "public": "true"}[tc.snapshot]
			writeFile(t, filepath.Join(dir, "obs", "a.json"), []byte(
				`{"schema_version":"obs.v0.1","captured_at":"2026-01-01T00:00:00Z","source":"deployed","assets":[{"id":"b","type":"aws_s3_bucket","vendor":"aws","properties":{"storage":{"kind":"bucket","access":{"public_read":`+access+`}}}}]}`))
			writeFile(t, filepath.Join(dir, "controls", "c.yaml"), []byte(actionTestControl))
			values := map[string]string{
				"github.action_path": actionPath, "runner.temp": filepath.Join(dir, "runner"),
				"inputs.snapshot-path": filepath.Join(dir, "obs"), "inputs.controls": filepath.Join(dir, "controls"),
				"inputs.now": tc.now, "inputs.stave-binary": "stave", "inputs.sarif": "true", "inputs.strict": "true",
			}
			failed, uploaded := "", false
			for _, step := range action.Runs.Steps {
				always := strings.Contains(step.If, "always()")
				if failed != "" && !always {
					continue
				}
				fill := func(s string) string {
					return expression.ReplaceAllStringFunc(s, func(m string) string {
						return values[expression.FindStringSubmatch(m)[1]]
					})
				}
				if step.Uses != "" {
					// GitHub's upload reads the file while its step runs.
					if !strings.Contains(step.If, "steps.evaluate.outputs.sarif-file") {
						t.Errorf("%s runs if %q: want the output of Evaluate, because hashFiles sees only the workspace", step.Name, step.If)
					}
					if data := readFile(t, fill(step.With["sarif_file"])); !strings.Contains(data, `"runs"`) {
						t.Errorf("no SARIF to upload: %.80s", data)
					}
					uploaded = true
					continue
				}
				if strings.Contains(step.If, "pull_request") {
					continue // needs GitHub
				}
				output := filepath.Join(dir, "output-"+step.ID)
				c := exec.CommandContext(t.Context(), "bash", "-c", fill(step.Run))
				c.Env = append(os.Environ(), "RUNNER_TEMP="+left[0], "TMPDIR="+left[1], "HOME="+left[2],
					"XDG_CACHE_HOME="+filepath.Join(left[2], "cache"), "GITHUB_OUTPUT="+output)
				for k, v := range step.Env {
					c.Env = append(c.Env, k+"="+fill(v))
				}
				if log, err := c.CombinedOutput(); err != nil {
					if failed == "" {
						failed = step.Name
					}
					if step.Name != tc.wantFailed {
						t.Errorf("%s: %v\n%s", step.Name, err, log)
					}
				}
				if data, err := os.ReadFile(output); err == nil { //nolint:gosec // the test's own file
					for line := range strings.Lines(string(data)) {
						if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
							values["steps."+step.ID+".outputs."+k] = v
						}
					}
				}
			}
			if failed != tc.wantFailed {
				t.Errorf("failed step %q, want %q", failed, tc.wantFailed)
			}
			if want := tc.wantFailed != "Evaluate"; uploaded != want {
				t.Errorf("SARIF uploaded: %v, want %v", uploaded, want)
			}
			for _, d := range left {
				err := filepath.WalkDir(d, func(path string, e os.DirEntry, err error) error {
					if err == nil && path != d && e.Name() != "other.txt" {
						t.Errorf("stays behind: %s", strings.TrimPrefix(path, dir))
					}
					return err
				})
				if err != nil {
					t.Error(err)
				}
			}
			readFile(t, filepath.Join(dir, "runner", "other.txt")) // still there
		})
	}
}

// goreleaser is the part of .goreleaser.yaml that names the release files.
type goreleaser struct {
	Builds []struct {
		Binary       string
		Goos, Goarch []string
	}
	Archives []struct {
		Formats      []string
		NameTemplate string `yaml:"name_template"`
	}
	Checksum struct {
		NameTemplate string `yaml:"name_template"`
	}
}

// TestStaveVerifyActionDownload runs the action's download with a curl that
// serves only the files that .goreleaser.yaml names. If a name changes in one
// of the two, the download fails here.
func TestStaveVerifyActionDownload(t *testing.T) {
	t.Parallel()
	var release goreleaser
	if err := yaml.Unmarshal([]byte(readFile(t, "../../.goreleaser.yaml")), &release); err != nil {
		t.Fatal(err)
	}
	build, archive := release.Builds[0], release.Archives[0]

	for name, tc := range map[string]struct {
		system, machine, version string // what uname prints, and the input
		goos, goarch             string
		tamper                   bool
		answer                   string // what the released stave does with missing data; default: exit 5
		wantError                string
	}{
		"linux amd64": {system: "Linux", machine: "x86_64", version: "v9.8.7", goos: "linux", goarch: "amd64"},
		"linux arm64": {system: "Linux", machine: "aarch64", version: "v9.8.7", goos: "linux", goarch: "arm64"},
		"macOS arm64": {system: "Darwin", machine: "arm64", version: "v9.8.7", goos: "darwin", goarch: "arm64"},
		"latest":      {system: "Linux", machine: "x86_64", version: "latest", goos: "linux", goarch: "amd64"},
		// v0.0.4 is the latest release until v0.0.5 is out.
		"latest calls missing data a pass": {system: "Linux", machine: "x86_64", version: "latest", goos: "linux", goarch: "amd64", answer: "exit 0", wantError: "needs Stave v0.0.5"},
		"wrong checksum":                   {system: "Linux", machine: "x86_64", version: "v9.8.7", goos: "linux", goarch: "amd64", tamper: true, wantError: "checksum"},
		"no such tag":                      {system: "Linux", machine: "x86_64", version: "v1.1.1", goos: "linux", goarch: "amd64", wantError: "v1.1.1"},
		"Windows":                          {system: "MINGW64_NT-10.0", machine: "x86_64", version: "v9.8.7", goos: "windows", goarch: "amd64", wantError: "stave-binary"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if !slices.Contains(build.Goos, tc.goos) || !slices.Contains(build.Goarch, tc.goarch) {
				t.Fatalf(".goreleaser.yaml doesn't build %s/%s", tc.goos, tc.goarch)
			}
			if !slices.Equal(archive.Formats, []string{"tar.gz"}) {
				t.Fatalf("the action unpacks tar.gz, the release has %v", archive.Formats)
			}
			dir := t.TempDir()
			files, bin, temp := filepath.Join(dir, "v9.8.7"), filepath.Join(dir, "bin"), filepath.Join(dir, "temp")
			for _, d := range []string{files, bin, temp} {
				if err := os.Mkdir(d, 0o750); err != nil {
					t.Fatal(err)
				}
			}
			asset := strings.NewReplacer("{{ .Version }}", "9.8.7", "{{ .Os }}", tc.goos, "{{ .Arch }}", tc.goarch).Replace(archive.NameTemplate) + ".tar.gz"
			data := tarGz(t, build.Binary, "#!/bin/sh\n[ \"$1\" = apply ] && "+cmp.Or(tc.answer, "exit 5")+"\necho released stave\n")
			sum := sha256.Sum256(data)
			if tc.tamper {
				data = append(data, 0)
			}
			writeFile(t, filepath.Join(files, asset), data)
			writeFile(t, filepath.Join(files, release.Checksum.NameTemplate),
				fmt.Appendf(nil, "%064d  other.tar.gz\n%x  %s\n", 0, sum, asset))
			for tool, script := range map[string]string{
				"uname": `[ "$1" = -s ] && echo "` + tc.system + `" || echo "` + tc.machine + `"`,
				"curl": `while [ $# -gt 0 ]; do case "$1" in -o) out=$2; shift ;; http*) url=$1 ;; esac; shift; done
case "$url" in
  https://api.github.com/repos/sufield/stave/releases/latest) echo '{"tag_name":"v9.8.7"}' ;;
  https://github.com/sufield/stave/releases/download/*) cp "` + dir + `/${url#https://github.com/sufield/stave/releases/download/}" "$out" 2>/dev/null || exit 22 ;;
  *) exit 22 ;;
esac`,
			} {
				if err := os.WriteFile(filepath.Join(bin, tool), []byte("#!/bin/sh\n"+script+"\n"), 0o700); err != nil { //nolint:gosec // an executable stub
					t.Fatal(err)
				}
			}
			output := filepath.Join(dir, "output")
			c := exec.CommandContext(t.Context(), "bash", filepath.Join(actionDir, "resolve.sh"))
			c.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "RUNNER_TEMP="+temp, "GITHUB_OUTPUT="+output,
				"INPUT_STAVE_BINARY=", "INPUT_STAVE_VERSION="+tc.version)
			log, err := c.CombinedOutput()
			if tc.wantError != "" {
				if err == nil || !strings.Contains(string(log), "::error::") || !strings.Contains(string(log), tc.wantError) {
					t.Errorf("want an error about %q, got %v:\n%s", tc.wantError, err, log)
				}
				if _, statErr := os.Stat(output); statErr == nil {
					t.Error("a failed download must give no binary")
				}
				return
			}
			if err != nil {
				t.Fatalf("%v:\n%s", err, log)
			}
			path := strings.TrimSpace(strings.TrimPrefix(readFile(t, output), "bin="))
			if out, err := exec.CommandContext(t.Context(), path).Output(); err != nil || string(out) != "released stave\n" {
				t.Errorf("%s: %v %s", path, err, out)
			}
		})
	}
	if !strings.Contains(readFile(t, filepath.Join(actionDir, "action.yml")), "resolve.sh") {
		t.Error("action.yml doesn't run resolve.sh")
	}
}

// TestStaveVerifyActionRefusesOldStave gives the action a binary of its own.
// The answer to a snapshot with missing data decides, because a build of an old
// source can call itself anything.
func TestStaveVerifyActionRefusesOldStave(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct{ script, wantError string }{
		"v0.0.4":           {`[ "$1" = apply ] && { echo COMPLIANT; exit 0; }; echo "stave version v0.0.4 (production)"`, "stave version v0.0.4 (production)"},
		"v0.0.3":           {`[ "$1" = apply ] && exit 2; echo "stave version v0.0.3"`, "stave version v0.0.3"},
		"old, called edge": {`[ "$1" = apply ] && exit 0; echo "stave version edge"`, "stave version edge"},
		"undecided":        {`[ "$1" = apply ] && exit 5`, ""},
		"no such file":     {"", "Can't run"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			bin, output := filepath.Join(dir, "stave"), filepath.Join(dir, "output")
			if tc.script != "" {
				if err := os.WriteFile(bin, []byte("#!/bin/sh\n"+tc.script+"\n"), 0o700); err != nil { //nolint:gosec // an executable stub
					t.Fatal(err)
				}
			}
			c := exec.CommandContext(t.Context(), "bash", filepath.Join(actionDir, "resolve.sh"))
			c.Env = append(os.Environ(), "RUNNER_TEMP="+dir, "GITHUB_OUTPUT="+output, "INPUT_STAVE_BINARY="+bin, "INPUT_STAVE_VERSION=latest")
			log, err := c.CombinedOutput()
			if tc.wantError == "" {
				if err != nil || readFile(t, output) != "bin="+bin+"\n" {
					t.Errorf("%v:\n%s", err, log)
				}
				return
			}
			if err == nil || !strings.Contains(string(log), "::error::") || !strings.Contains(string(log), "v0.0.5") || !strings.Contains(string(log), tc.wantError) {
				t.Errorf("want an error with v0.0.5 and %q, got %v:\n%s", tc.wantError, err, log)
			}
			if strings.Contains(string(log), "COMPLIANT") {
				t.Errorf("the log shows the old version's pass:\n%s", log)
			}
			if _, statErr := os.Stat(output); statErr == nil {
				t.Error("a refused binary must not reach the next step")
			}
		})
	}
}

func tarGz(t *testing.T, name, content string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Size: int64(len(content))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write([]byte(content)); err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(tw.Close(), gz.Close()); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}
