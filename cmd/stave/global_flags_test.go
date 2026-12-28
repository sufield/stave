package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/sufield/stave/cmd"
)

// evaluationFiles copies the fixture to a new folder and adds before.json and
// now.json: two evaluations of it, and base.json, the baseline of before.json.
func evaluationFiles(t *testing.T) string {
	t.Helper()
	dir := copyFixture(t, "aws")
	report, _ := runStaveIn(t, dir, append([]string{"apply", "--include-atomic", "--format", "json"}, evalArgs...)...)
	writeFile(t, filepath.Join(dir, "before.json"), report)
	writeFile(t, filepath.Join(dir, "now.json"), report)
	runStaveIn(t, dir, "ci", "baseline", "save", "--in", "before.json", "--out", "base.json")
	return dir
}

// globalFlagWorks says whether a global flag has an effect in a command.
func globalFlagWorks(flag, command string) bool {
	switch flag {
	case "path-mode":
		return slices.Contains([]string{"stave apply", "stave diff", "stave ci baseline check"}, command)
	case "quiet":
		return !slices.Contains([]string{"stave version", "stave completion", "stave gen-man"}, command)
	}
	return true
}

// A global flag that a command can't use is an error that says where it works.
// Its variable is for all commands, so there it changes nothing, not even with
// a bad value.
func TestGlobalFlagWithoutMeaningIsAnError(t *testing.T) {
	t.Parallel()
	app, err := cmd.NewApp()
	if err != nil {
		t.Fatal(err)
	}
	args := map[string][]string{
		"path-mode": {"--path-mode", "full"},
		"quiet":     {"--quiet"},
	}
	walkRunnable(app.Root, func(c *cobra.Command) {
		for flag := range args {
			if globalFlagWorks(flag, c.CommandPath()) || c.Name() == "help" {
				continue
			}
			t.Run(c.CommandPath()+" --"+flag, func(t *testing.T) {
				t.Parallel()
				words := append(strings.Fields(c.CommandPath())[1:], map[string][]string{"control": {"CTL.S3.PUBLIC.001"}, "completion": {"bash"}, "gen-man": {t.TempDir()}}[c.Name()]...)
				code, out := staveOut(t, sanitizeFixture, nil, append(slices.Clone(words), args[flag]...)...)
				if code != 2 || !strings.Contains(out, "--"+flag+" has no effect") {
					t.Errorf("exit %d, want 2 and the flag:\n%.500s", code, out)
				}
				name := "STAVE_" + strings.ToUpper(strings.ReplaceAll(flag, "-", "_"))
				_, plain := staveOut(t, sanitizeFixture, nil, words...)
				if _, got := staveOut(t, sanitizeFixture, []string{name + "=bogus"}, words...); strings.Contains(got, name) || len(got) != len(plain) {
					t.Errorf("%s changed the run:\n%.500s", name, got)
				}
			})
		}
	})
}

// A flag that was removed, or that moved to some commands, says so.
func TestRemovedFlagsSayWhy(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		args string
		want []string
	}{
		{"version --yes", []string{"--yes", "was removed", "did nothing", "Delete it"}},
		{"version -y", []string{"-y", "was removed", "did nothing", "Delete it"}},
		{"--yes version", []string{"--yes", "was removed"}},
		{"-y version", []string{"-y", "was removed"}},
		{"version --log-timings", []string{"--log-timings", "was removed", "did nothing"}},
		{"apply --skip-freshness", []string{"--skip-freshness", "was removed", "--assert-recent"}},
		{"apply --freshness-threshold 1h", []string{"--freshness-threshold", "was removed", "--assert-recent"}},
		{"--strict lint", []string{"stave apply --strict", "stave lint --strict"}},
		{"plan --strict", []string{"stave apply --strict", "stave lint --strict"}},
		{"--force ci baseline save", []string{"stave ci baseline save --force"}},
		{"apply --force", []string{"stave ci baseline save --force"}},
	} {
		t.Run(tc.args, func(t *testing.T) {
			t.Parallel()
			code, out := staveOut(t, sanitizeFixture, nil, strings.Fields(tc.args)...)
			for _, want := range tc.want {
				if code != 2 || !strings.Contains(out, want) {
					t.Errorf("exit %d, want 2 and %q:\n%s", code, want, out)
				}
			}
		})
	}
}

// --force overwrites the file named by --out, and follows no symlink unless
// --allow-symlink-output is there too.
func TestBaselineSaveForce(t *testing.T) {
	t.Parallel()
	dir := evaluationFiles(t)
	save := func(out string, flags ...string) int {
		code, _ := staveOut(t, dir, nil, append([]string{"ci", "baseline", "save", "--in", "now.json", "--out", out}, flags...)...)
		return code
	}
	is := func(name, want string) bool { return readFile(t, filepath.Join(dir, name)) == want }

	writeFile(t, filepath.Join(dir, "old.json"), []byte("old"))
	writeFile(t, filepath.Join(dir, "other.json"), []byte("other"))
	if code := save("old.json"); code == 0 || !is("old.json", "old") {
		t.Errorf("without --force: exit %d, and the file must stay", code)
	}
	if code := save("old.json", "--force"); code != 0 || is("old.json", "old") {
		t.Errorf("with --force: exit %d, and the file must be new", code)
	}
	if !is("other.json", "other") {
		t.Error("--force changed another file")
	}

	writeFile(t, filepath.Join(dir, "target.json"), []byte("target"))
	if err := os.Symlink("target.json", filepath.Join(dir, "link.json")); err != nil {
		t.Skip("no symlinks here")
	}
	for _, flags := range [][]string{nil, {"--force"}, {"--allow-symlink-output"}} {
		if code := save("link.json", flags...); code == 0 || !is("target.json", "target") {
			t.Errorf("%v: exit %d, and the target of the link must stay", flags, code)
		}
	}
	if code := save("link.json", "--force", "--allow-symlink-output"); code != 0 || is("target.json", "target") {
		t.Errorf("with both: exit %d, and the target must be new", code)
	}
}

// Every command that changes the acceptance file follows a symlink only with
// --allow-symlink-output.
func TestExemptSymlink(t *testing.T) {
	t.Parallel()
	for name, args := range map[string][]string{
		"acknowledge": {"--control-id", "CTL.S3.PUBLIC.001", "--asset-id", "b", "--reason", "r", "--approver", "a", "--expires", "2099-01-01"},
		"except":      {"--control-id", "CTL.S3.PUBLIC.001", "--asset-id", "b"},
		"asset":       {"--pattern", "b"},
		"remove":      {"--id", "CTL.S3.PUBLIC.001@canary-accepted-bucket"},
	} {
		dir := copyFixture(t, "aws")
		if name == "remove" { // the fixture's entry has no id
			if code, out := staveOut(t, dir, nil, "exempt", "acknowledge", "--file", "acceptance.yaml", "--control-id", "CTL.S3.PUBLIC.001", "--asset-id", "z", "--reason", "r", "--approver", "a", "--expires", "2099-01-01"); code != 0 {
				t.Fatal(out)
			}
			args = []string{"--id", "CTL.S3.PUBLIC.001@z"}
		}
		if err := os.Symlink("acceptance.yaml", filepath.Join(dir, "link.yaml")); err != nil {
			t.Skip("no symlinks here")
		}
		before := readFile(t, filepath.Join(dir, "acceptance.yaml"))
		run := append([]string{"exempt", name, "--file", "link.yaml"}, args...)
		if code, _ := staveOut(t, dir, nil, run...); code == 0 || readFile(t, filepath.Join(dir, "acceptance.yaml")) != before {
			t.Errorf("%s wrote through the link: exit %d", name, code)
		}
		if code, out := staveOut(t, dir, nil, append(run, "--allow-symlink-output")...); code != 0 || readFile(t, filepath.Join(dir, "acceptance.yaml")) == before {
			t.Errorf("%s --allow-symlink-output: exit %d\n%s", name, code, out)
		}
	}
	if code, out := staveOut(t, sanitizeFixture, nil, "version", "--allow-symlink-output"); code != 2 || !strings.Contains(out, "--log-file") {
		t.Errorf("a command that writes no file: exit %d\n%s", code, out)
	}
}

// --quiet hides the result in every format, and nothing else.
func TestQuietHidesOnlyTheResult(t *testing.T) {
	t.Parallel()
	dir := evaluationFiles(t)
	finding := append([]string{"diagnose", "finding", "--control-id", "CTL.TEST.SHAPES.001", "--asset-id", "arn:aws:s3:::canary-phi-bucket"}, evalArgs...)
	for _, args := range [][]string{
		append([]string{"apply"}, evalArgs...),
		append([]string{"apply", "--format", "json"}, evalArgs...),
		append([]string{"lint"}, evalArgs...),
		append([]string{"lint", "--format", "json"}, evalArgs...),
		{"plan", "--observations", "obs", "--controls", "controls"},
		append([]string{"diff", "obs", "obs"}, "--controls", "controls", "--eval-time", "2026-01-15T00:00:00Z"),
		{"diff", "before.json", "now.json"},
		{"diff", "--drift", "--observations", "obs"},
		append([]string{"diagnose"}, evalArgs...),
		finding,
		{"diagnose", "trace", "--control", "CTL.TEST.SHAPES.001", "--controls", "controls", "--observation", "obs/2026-01-11T000000Z.json", "--asset-id", "arn:aws:s3:::canary-phi-bucket"},
		{"diagnose", "control", "CTL.S3.PUBLIC.001"},
		append([]string{"diagnose", "bisect", "--control-id", "CTL.TEST.REGION.001"}, evalArgs...),
		{"diagnose", "fingerprint", "--controls", "controls"},
		append([]string{"ci", "gate", "--policy", "fail_on_overdue_upcoming"}, evalArgs...),
		{"ci", "gate", "--policy", "fail_on_any_violation", "--in", "now.json", "--format", "json"},
		{"ci", "baseline", "save", "--in", "now.json", "--out", "again.json", "--force"},
		{"ci", "baseline", "check", "--in", "now.json", "--baseline", "base.json"},
		{"exempt", "list", "--file", "acceptance.yaml"},
	} {
		run := func(flags ...string) (string, string, int) {
			c := staveCmd(t, dir, nil, append(slices.Clone(args), flags...)...)
			var stdout, stderr strings.Builder
			c.Stdout, c.Stderr = &stdout, &stderr
			_ = c.Run()
			return stdout.String(), stderr.String(), c.ProcessState.ExitCode()
		}
		name := strings.Join(args[:min(3, len(args))], " ")
		out, warned, want := run()
		quiet, stillWarned, got := run("--quiet")
		if out == "" || quiet != "" || got != want {
			t.Errorf("%s: %d bytes without --quiet and %d with it; exit %d and %d", name, len(out), len(quiet), want, got)
		}
		if strings.Contains(warned, "suppressed") && !strings.Contains(stillWarned, "suppressed") {
			t.Errorf("%s: --quiet hid the warnings:\n%s", name, warned)
		}
	}
	if code, out := staveOut(t, dir, nil, "apply", "--observations", "nofolder", "--quiet"); code != 2 || !strings.Contains(out, "nofolder") {
		t.Errorf("--quiet hid an error: exit %d\n%s", code, out)
	}
	if _, out := staveOut(t, dir, []string{"STAVE_SANITISE=1"}, "exempt", "list", "--quiet"); !strings.Contains(out, "STAVE_SANITIZE") {
		t.Errorf("--quiet hid a warning:\n%s", out)
	}
}

// ci baseline check shows paths as --path-mode says.
func TestBaselineCheckFollowsPathMode(t *testing.T) {
	t.Parallel()
	dir := evaluationFiles(t)
	args := []string{"ci", "baseline", "check", "--in", dir + "/now.json", "--baseline", dir + "/base.json"}
	for flag, whole := range map[string]bool{"--path-mode=base": false, "--path-mode=full": true, "--quiet=false": false} {
		stdout, _ := runStaveIn(t, dir, append(slices.Clone(args), flag)...)
		if got := strings.Contains(string(stdout), dir); got != whole || !strings.Contains(string(stdout), "now.json") {
			t.Errorf("%s: whole path shown = %v, want %v\n%.400s", flag, got, whole, stdout)
		}
	}
}
