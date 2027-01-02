package main

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/sufield/stave/cmd"
)

// A mistake in something that the user typed, or in a file that the user named,
// ends with exit 2. Exit 4 is only for Stave's own faults.

// badValues are the mistakes for one kind of value. A value with a slash is in the
// folder that mistakeFixture makes.
var badValues = map[string][]string{
	"report":            {"bad/missing.json", "bad/folder", "bad/malformed.json", "base.json", "obs/2026-01-09T000000Z.json"},
	"baseline":          {"bad/missing.json", "bad/folder", "bad/malformed.json", "now.json", "obs/2026-01-09T000000Z.json"},
	"acceptance":        {"bad/missing.yaml", "bad/folder", "bad/malformed.yaml", "controls/CTL.TEST.LIMIT.001.yaml"},
	"new or old":        {"bad/folder", "bad/malformed.yaml", "controls/CTL.TEST.LIMIT.001.yaml"}, // a missing file is made
	"snapshot":          {"bad/missing.json", "bad/folder", "bad/malformed.json", "now.json"},
	"snapshots":         {"bad/missing", "now.json", "bad/malformed", "bad/reports", "bad/folder"},
	"snapshots to lint": {"bad/missing", "now.json", "bad/malformed", "bad/reports"}, // no file yet is a warning: NO_SNAPSHOTS
	"controls":          {"bad/missing", "now.json", "bad/malformed", "bad/reports", "bad/folder"},
	"chains":            {"bad/missing", "now.json", "bad/malformed", "controls"},
	"input":             {"bad/missing.json", "bad/folder", "bad/malformed.json", "base.json"},
	"output file":       {"bad/missing/file", "bad/folder"},
	"new folder":        {"bad/folder"}, // a missing folder is made
	"duration":          {"long", "5x", "-1h"},
	"time":              {"yesterday", "2026-13-45T00:00:00Z", "2026-01-15"},
	"date":              {"soon", "2020-13-45"},
	"control ID":        {"not-an-id", "CTL.NOPE.NOTHING.001"},
	"asset ID":          {"no-such-asset"},
	"accepted ID":       {"no-at-sign", "CTL.NOPE.NOTHING.001@b", "CTL.TEST.LIMIT.001@no-such-asset"},
	"name":              {"bogus"},
	"template":          {"{{.Nope"},
	"switch":            {"maybe"},
}

// kindOfFlag says what each flag takes. An entry for one command, such as "stave
// lint --in", wins over the one for the flag. A kind that starts with "any" has
// no wrong value, for the reason that follows.
var kindOfFlag = map[string]string{
	"--acknowledgment-file": "acceptance", "--exempt-file": "acceptance", "--file": "acceptance",
	"stave exempt acknowledge --file": "new or old", "stave exempt asset --file": "new or old", "stave exempt except --file": "new or old",
	"--in": "report", "stave lint --in": "input", "--previous-output": "report", "--baseline": "baseline",
	"stave ci baseline save --out": "new folder",
	"--controls":                   "controls", "--observations": "snapshots", "stave lint --observations": "snapshots to lint", "--observation": "snapshot", "--chains": "chains",
	"--trace": "output file", "--log-file": "output file", "--cpu-profile": "output file", "--mem-profile": "output file",
	"--assert-recent": "duration", "--max-unsafe": "duration", "--eval-time": "time", "--expires": "date", "--review-cadence": "duration",
	"--exclude-controls": "control ID", "--control-id": "control ID", "--control": "control ID", "--compensating": "control ID",
	"--asset-id": "asset ID", "--resource": "asset ID", "--id": "accepted ID",
	"stave exempt acknowledge --asset-id": "any: no snapshot is read, so no asset is known",
	"stave exempt except --asset-id":      "any: no snapshot is read, so no asset is known",
	"--pattern":                           "any: no snapshot is read, so no asset is known",
	"--reason":                            "any text", "--approver": "any text", "--signal-contains": "any text to look for",
	"--asset-type": "name", "--case": "name", "--change-type": "name", "--check": "name", "--exclude-lifecycle": "name", "--format": "name",
	"--kind": "name", "--log-format": "name", "--log-level": "name", "--mode": "name", "--pack": "name", "--path-mode": "name",
	"--policy": "name", "--schema-version": "name", "--services": "name", "--type": "name", "--template": "template",
}

// badArguments has the mistakes in the arguments of each command that takes some.
var badArguments = map[string][]string{
	"stave completion":       {"", "bogus"},
	"stave diagnose control": {"", "not-an-id", "CTL.NOPE.NOTHING.001"},
	"stave gen-man":          {"", "now.json"},
	"stave diff": {
		"", "now.json", "bad/missing.json now.json", "now.json bad/missing.json", "bad/malformed.json now.json", "base.json now.json",
		"now.json obs/2026-01-09T000000Z.json", "obs1 now.json", "obs1 bad/missing", "obs1 bad/folder", "bad/malformed obs2", "obs1 bad/reports",
		"--drift bad/missing.json obs1/a.json", "--drift obs1/a.json bad/malformed.json", "--drift obs1/a.json now.json", "--drift obs1/a.json bad/folder",
	},
}

// mistakeFixture is flagFixture with the files of badValues.
func mistakeFixture(t *testing.T) string {
	t.Helper()
	dir := flagFixture(t)
	for name, text := range map[string]string{
		"malformed.json": `{"findings": [`, "malformed.yaml": "a: [\n", "malformed/a.json": "{", "malformed/CTL.BAD.YAML.001.yaml": "a: [\n",
		"reports/now.json": readFile(t, filepath.Join(dir, "now.json")), "reports/acceptance.yaml": readFile(t, filepath.Join(dir, "acceptance.yaml")), "folder/README.md": "nothing",
	} {
		path := filepath.Join(dir, "bad", name)
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		writeFile(t, path, []byte(text))
	}
	return dir
}

func TestUserMistakesExitWith2(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("runs the stave binary many times")
	}
	app, err := cmd.NewApp()
	if err != nil {
		t.Fatal(err)
	}
	fixture := mistakeFixture(t)
	check := func(line string, args []string, names ...string) {
		t.Run(line, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			if err := os.CopyFS(dir, os.DirFS(fixture)); err != nil {
				t.Fatal(err)
			}
			code, out := staveOut(t, dir, nil, args...)
			if code != 2 {
				t.Errorf("exit %d, want 2:\n%.900s", code, out)
			}
			named := len(names) == 0
			for _, name := range names {
				named = named || strings.Contains(out, name)
			}
			if !named {
				t.Errorf("the message names none of %q:\n%.900s", names, out)
			}
			if problem := badMessage(out); problem != "" {
				t.Errorf("%s:\n%.900s", problem, out)
			}
		})
	}

	used := map[string]bool{}
	flag := func(command string) func(*pflag.Flag) {
		return func(f *pflag.Flag) {
			name := command + " --" + f.Name
			if f.Name == "help" {
				return
			}
			kind := kindOfFlag[name]
			if used[name] = true; kind == "" {
				used["--"+f.Name] = true
				kind = kindOfFlag["--"+f.Name]
			}
			if t := f.Value.Type(); kind == "" && (t == "bool" || t == "count") {
				kind = "switch"
			}
			if strings.HasPrefix(kind, "any") {
				return
			}
			if len(badValues[kind]) == 0 {
				t.Errorf("%s: say in kindOfFlag what it takes, so that its mistakes are tested", name)
			}
			_, prefix, _ := strings.Cut(command, " ")
			base := flagRuns[name].base
			switch base {
			case "":
				base = flagBases[command]
			case none:
				base = ""
			}
			for _, value := range badValues[kind] {
				args := append(strings.Fields(prefix+" "+base), "--"+f.Name+"="+value)
				check(fmt.Sprintf("%s=%s", name, value), args, "--"+f.Name, filepath.Base(value))
			}
		}
	}
	app.Root.PersistentFlags().VisitAll(flag("stave"))
	walkRunnable(app.Root, func(c *cobra.Command) {
		command := c.CommandPath()
		c.LocalNonPersistentFlags().VisitAll(flag(command))

		_, prefix, _ := strings.Cut(command, " ")
		cases, ok := badArguments[command]
		if takesArguments := strings.Contains(c.Use, " "); takesArguments != ok {
			t.Errorf("%s (%s): badArguments must have exactly the commands that take arguments", command, c.Use)
		}
		if !ok {
			check(command+" with an extra argument", append(strings.Fields(prefix+" "+flagBases[command]), "extra"), "extra")
		}
		for _, line := range cases {
			check(command+" "+line, strings.Fields(prefix+" "+line))
		}
	})
	for name := range kindOfFlag {
		if !used[name] {
			t.Errorf("kindOfFlag has %s, but Stave doesn't", name)
		}
	}
}

// These depend on which flags were typed, not on the value of one.
func TestUserMistakesInCombination(t *testing.T) {
	t.Parallel()
	dir := mistakeFixture(t)
	for _, tc := range []struct {
		line string
		exit int
		want string
	}{
		{"diagnose finding --control-id CTL.TEST.LIMIT.001 --controls controls --observations obs", 2, "asset-id"},
		{"diagnose finding --asset-id a --controls controls --observations obs", 2, "control-id"},
		{"diagnose finding --control-id= --asset-id a --controls controls --observations obs", 2, "--control-id"},
		{"lint --in now.json --kind observation --schema-version obs.v9", 2, "obs.v9"},
		{"plan --services s3,bogus", 2, "bogus"},
		{"apply --services s3,bogus --observations obs", 2, "bogus"},
		{"exempt list", 0, "0 acknowledgments"}, // no file yet
		{"exempt list --file ./stave-acknowledgments.yaml", 2, "stave-acknowledgments.yaml"},
		{"exempt remove --id CTL.S3.PUBLIC.001@a", 2, "CTL.S3.PUBLIC.001@a"},
		{"ci baseline save --in now.json --out base.json", 2, "--force"},
	} {
		code, out := staveOut(t, dir, nil, strings.Fields(tc.line)...)
		if code != tc.exit || !strings.Contains(out, tc.want) {
			t.Errorf("%s: exit %d, want %d and %q:\n%.700s", tc.line, code, tc.exit, tc.want, out)
		}
		if problem := badMessage(out); problem != "" {
			t.Errorf("%s: %s:\n%.700s", tc.line, problem, out)
		}
	}
}

func TestUnreadableFilesExitWith2(t *testing.T) {
	t.Parallel()
	if os.Getuid() == 0 {
		t.Skip("root can read every file")
	}
	dir := mistakeFixture(t)
	at := func(name string) string { return filepath.Join(dir, name) }
	for _, locked := range []string{"locked-obs/a.json", "locked-controls/a.yaml", "locked-chains/a.yaml"} {
		if err := os.MkdirAll(filepath.Dir(at(locked)), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(at(locked), []byte("{}"), 0o000); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(at("locked-out"), 0o550); err != nil { //nolint:gosec // a folder needs the x bit.
		t.Fatal(err)
	}
	for line, want := range map[string]string{
		"apply --controls controls --observations locked-obs":                "locked-obs/a.json",
		"plan --controls controls --observations locked-obs":                 "locked-obs/a.json",
		"apply --controls locked-controls --observations obs":                "locked-controls/a.yaml",
		"plan --controls controls --observations obs --chains locked-chains": "locked-chains",
		"gen-man locked-out": "locked-out",
	} {
		code, out := staveOut(t, dir, nil, strings.Fields(line)...)
		if problem := badMessage(out); code != 2 || !strings.Contains(out, want) || problem != "" {
			t.Errorf("%s: exit %d, want 2 and %q (%s):\n%.700s", line, code, want, problem, out)
		}
	}
}

var (
	messageLine = regexp.MustCompile(`(?m)^  Message: (.*)$`)
	fileName    = regexp.MustCompile(`[\w.-]+\.(json|yaml)\b`)
)

// badMessage says what is wrong with an error message: it says something twice, or
// it doesn't say how to fix the problem.
func badMessage(out string) string {
	m := messageLine.FindStringSubmatch(out)
	if m == nil {
		return ""
	}
	seen := map[string]bool{}
	for _, part := range append(strings.Split(m[1], ": "), fileName.FindAllString(m[1], -1)...) {
		if seen[part] && len(part) > 3 {
			return fmt.Sprintf("the message says %q twice", part)
		}
		seen[part] = true
	}
	if strings.Contains(out, "Check the command arguments and rerun with -v") {
		return "the message has no fix"
	}
	return ""
}
