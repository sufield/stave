package main

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/sufield/stave/cmd"
)

var evalArgs = []string{"--controls", "controls", "--observations", "obs", "--eval-time", "2026-01-15T00:00:00Z"}

// An extra word is an error in every command, also in one that only groups
// others.
func TestExtraWordStopsEveryCommand(t *testing.T) {
	t.Parallel()
	app, err := cmd.NewApp()
	if err != nil {
		t.Fatal(err)
	}
	var visit func(*cobra.Command)
	visit = func(c *cobra.Command) {
		for _, sub := range c.Commands() {
			visit(sub)
		}
		if c.Name() == "help" {
			return // Cobra's own; its words are command names
		}
		t.Run(c.CommandPath(), func(t *testing.T) {
			t.Parallel()
			args := strings.Fields(c.CommandPath())[1:]
			args = append(args, "one", "two", "three")
			if code, out := staveOut(t, sanitizeFixture, nil, args...); code != 2 || !strings.Contains(out, "one") && !strings.Contains(out, "received 3") {
				t.Errorf("exit %d, want 2 and the word:\n%s", code, out)
			}
		})
	}
	visit(app.Root)
}

// A flag that has no meaning with the other flags is an error that names both.
func TestFlagWithoutMeaningIsAnError(t *testing.T) {
	t.Parallel()
	apply := append([]string{"apply"}, evalArgs...)
	overdue := append([]string{"ci", "gate", "--policy", "fail_on_overdue_upcoming"}, evalArgs...)
	anyViolation := []string{"ci", "gate", "--policy", "fail_on_any_violation"}
	newViolation := []string{"ci", "gate", "--policy", "fail_on_new_violation"}
	lintFile := []string{"lint", "--in", "obs/2026-01-09T000000Z.json"}
	lintExempt := []string{"lint", "--exempt-file", "acceptance.yaml"}
	diagnose := append([]string{"diagnose"}, evalArgs...)
	finding := append([]string{"diagnose", "finding", "--control-id", "CTL.TEST.SHAPES.001", "--asset-id", "arn:aws:s3:::canary-phi-bucket"}, evalArgs...)

	for _, tc := range []struct {
		args  []string // the flags that stay
		extra string   // the flag that has no meaning with them
		other string   // the flag that makes it so
	}{
		{overdue, "--baseline nofile", "--policy"},
		{overdue, "--in nofile", "--policy"},
		{anyViolation, "--baseline nofile", "--policy"},
		{anyViolation, "--controls controls", "--policy"},
		{anyViolation, "--exclude-controls CTL.S3.PUBLIC.001", "--policy"},
		{anyViolation, "--observations obs", "--policy"},
		{anyViolation, "--max-unsafe 1h", "--policy"},
		{anyViolation, "--acknowledgment-file nofile", "--policy"},
		{newViolation, "--observations obs", "--policy"},
		{newViolation, "--acknowledgment-file nofile", "--policy"},

		{apply, "--all --format json", "--all"},
		{apply, "--all --pack entropy", "--all"},
		{apply, "--all --services s3", "--all"},
		{apply, "--all --include-atomic", "--all"},
		{apply, "--all --findings-only", "--all"},
		{apply, "--all --indeterminate-only", "--all"},
		{apply, "--findings-only --indeterminate-only", "--findings-only"},
		{[]string{"apply", "--controls", "controls"}, "--assert-recent 1h --observations -", "--observations"},

		{[]string{"plan", "--services", "s3"}, "--chains nofile", "--observations"},
		{[]string{"plan", "--services", "s3"}, "--no-pager", "--observations"},

		{append([]string{"lint"}, evalArgs...), "--schema-version obs.v0.1", "--in"},
		{append([]string{"lint"}, evalArgs...), "--kind control", "--in"},
		{append([]string{"lint"}, evalArgs...), "--template {{.}} --format json", "--template"},
		{lintFile, "--controls controls", "--in"},
		{lintFile, "--observations obs", "--in"},
		{lintFile, "--max-unsafe 1h", "--in"},
		{lintFile, "--eval-time 2026-01-15T00:00:00Z", "--in"},
		{lintFile, "--assert-recent 1h", "--in"},
		{lintExempt, "--in nofile", "--exempt-file"},
		{lintExempt, "--controls controls", "--exempt-file"},
		{lintExempt, "--observations obs", "--exempt-file"},
		{lintExempt, "--max-unsafe 1h", "--exempt-file"},
		{lintExempt, "--eval-time 2026-01-15T00:00:00Z", "--exempt-file"},
		{lintExempt, "--assert-recent 1h", "--exempt-file"},
		{lintExempt, "--check collector-contract", "--exempt-file"},
		{lintExempt, "--format json", "--exempt-file"},
		{lintExempt, "--template x", "--exempt-file"},
		{lintExempt, "--fix-hints", "--exempt-file"},

		{diagnose, "--template {{.}} --format json", "--template"},
		{finding, "--template {{.}} --format json", "--template"},

		{[]string{"diff", "--drift", "--observations", "obs"}, "--max-unsafe 1h", "--drift"},
		{[]string{"diff", "obs", "obs"}, "--asset-id x", "--drift"},
		{[]string{"diff", "obs", "obs"}, "--no-pager", "--drift"},
		{[]string{"diff", "obs", "obs"}, "--fail-on-new", "directories"},

		{[]string{"version"}, "--details --verify", "--details"},
	} {
		t.Run(strings.Join(tc.args[:1], " ")+" "+tc.extra+" with "+tc.other, func(t *testing.T) {
			t.Parallel()
			extra := strings.Fields(tc.extra)
			code, out := staveOut(t, sanitizeFixture, nil, append(slices.Clone(tc.args), extra...)...)
			name := strings.TrimPrefix(extra[0], "--")
			if code != 2 || !strings.Contains(out, name) || !strings.Contains(out, strings.TrimPrefix(tc.other, "--")) {
				t.Errorf("exit %d, want 2 and both %s and %s:\n%.600s", code, extra[0], tc.other, out)
			}
		})
	}
}

// A flag that takes fixed values refuses any other value, in every command.
// The values are those that the Tab key offers.
func TestUnknownValueIsAnError(t *testing.T) {
	t.Parallel()
	app, err := cmd.NewApp()
	if err != nil {
		t.Fatal(err)
	}
	checked := map[string]bool{}
	walkRunnable(app.Root, func(c *cobra.Command) {
		for _, flag := range []string{"format", "mode", "case", "check", "type", "change-type", "exclude-lifecycle", "policy"} {
			if c.Flags().Lookup(flag) == nil {
				continue
			}
			checked[flag] = true
			t.Run(c.CommandPath()+" --"+flag, func(t *testing.T) {
				t.Parallel()
				args := strings.Fields(c.CommandPath())[1:]
				if c.Name() == "control" {
					args = append(args, "CTL.S3.PUBLIC.001")
				}
				code, out := staveOut(t, sanitizeFixture, nil, append(args, "--"+flag, "bogus")...)
				if code != 2 || !strings.Contains(out, "--"+flag) || !strings.Contains(out, "bogus") {
					t.Errorf("exit %d, want 2, --%s and the value:\n%.600s", code, flag, out)
				}
			})
		}
	})
	if len(checked) != 8 {
		t.Errorf("checked only %v", checked)
	}
}

// diagnose finding has --template, so the template decides the output.
func TestFindingTemplate(t *testing.T) {
	t.Parallel()
	args := append([]string{"diagnose", "finding", "--control-id", "CTL.TEST.SHAPES.001", "--asset-id", "arn:aws:s3:::canary-phi-bucket", "--template", "id={{.Control.ID}}"}, evalArgs...)
	stdout, _ := runStaveIn(t, sanitizeFixture, args...)
	if got := strings.TrimSpace(string(stdout)); got != "id=CTL.TEST.SHAPES.001" {
		t.Errorf("got %.300q", got)
	}
}

// --type and --expired filter the JSON list as they filter the table.
func TestExemptListFiltersJSON(t *testing.T) {
	t.Parallel()
	file := filepath.Join(t.TempDir(), "a.yaml")
	run := func(args ...string) {
		t.Helper()
		if code, out := staveOut(t, ".", nil, append(append([]string{"exempt"}, args...), "--file", file)...); code != 0 {
			t.Fatalf("%v: exit %d: %s", args, code, out)
		}
	}
	for _, asset := range []string{"kept", "revoked"} {
		run("acknowledge", "--control-id", "CTL.S3.PUBLIC.001", "--asset-id", asset, "--reason", "r", "--approver", "a", "--expires", "2099-01-01")
	}
	run("remove", "--id", "CTL.S3.PUBLIC.001@revoked")
	run("except", "--control-id", "CTL.S3.PUBLIC.001", "--asset-id", "excepted")
	run("asset", "--pattern", "exempted-*")

	names := []string{"kept", "revoked", "excepted", "exempted-*"}
	for _, tc := range []struct {
		flags []string
		want  []string
	}{
		{nil, []string{"kept", "excepted", "exempted-*"}},
		{[]string{"--expired"}, names},
		{[]string{"--type", "exception"}, []string{"excepted"}},
		{[]string{"--type", "acknowledgment"}, []string{"kept"}},
		{[]string{"--type", "exemption"}, []string{"exempted-*"}},
	} {
		for _, format := range []string{"table", "json"} {
			stdout, _ := runStaveIn(t, ".", append([]string{"exempt", "list", "--file", file, "--format", format}, tc.flags...)...)
			if format == "json" && !json.Valid(stdout) {
				t.Fatalf("not JSON: %s", stdout)
			}
			for _, name := range names {
				if got, want := bytes.Contains(stdout, []byte(name)), slices.Contains(tc.want, name); got != want {
					t.Errorf("%s %v: %s listed = %v, want %v\n%s", format, tc.flags, name, got, want, stdout)
				}
			}
		}
	}
}

// "Run with --verbose to view" must be true, wherever the flag is.
func TestVerboseShowsTheWarnings(t *testing.T) {
	t.Parallel()
	for _, args := range [][]string{
		append(append([]string{"apply"}, evalArgs...), "--verbose"),
		append([]string{"--verbose", "apply"}, evalArgs...),
		append(append([]string{"lint"}, evalArgs...), "-v"),
	} {
		_, out := staveOut(t, sanitizeFixture, nil, args...)
		if strings.Contains(out, "suppressed") || !strings.Contains(out, "level=WARN") {
			t.Errorf("%v: the warnings are still hidden:\n%.600s", args, out)
		}
	}
}
