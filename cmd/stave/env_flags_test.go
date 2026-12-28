package main

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/sufield/stave/cmd"
	"github.com/sufield/stave/internal/env"
)

// envCommands returns every command of the tree that has the flag.
func envCommands(t *testing.T, flag string) []*cobra.Command {
	t.Helper()
	app, err := cmd.NewApp()
	if err != nil {
		t.Fatal(err)
	}
	var out []*cobra.Command
	walkRunnable(app.Root, func(c *cobra.Command) {
		if c.Flags().Lookup(flag) != nil || c.InheritedFlags().Lookup(flag) != nil {
			out = append(out, c)
		}
	})
	return out
}

// Every command that has the flag of a variable reads the variable: a bad
// value stops it like a bad flag, and the message names the variable.
func TestBadVariableStopsEveryCommand(t *testing.T) {
	t.Parallel()
	bad := map[string]string{
		"STAVE_SANITIZE": "maybe", "STAVE_QUIET": "maybe", "STAVE_PATH_MODE": "long", "STAVE_FORMAT": "bogus",
		"STAVE_EVAL_TIME": "yesterday", "STAVE_MAX_UNSAFE": "long", "STAVE_CI_FAILURE_POLICY": "bogus",
	}
	for _, e := range env.All() {
		if e.Flag == "" || e.Flag == "controls" || e.Flag == "observations" { // folders: TestMissingFolderInVariable
			continue
		}
		value, ok := bad[e.Name]
		if !ok {
			t.Errorf("no bad value for %s in this test", e.Name)
			continue
		}
		commands := envCommands(t, e.Flag)
		if len(commands) == 0 {
			t.Errorf("no command has --%s, the flag of %s", e.Flag, e.Name)
		}
		for _, c := range commands {
			if !globalFlagWorks(e.Flag, c.CommandPath()) {
				continue // TestGlobalFlagWithoutMeaningIsAnError
			}
			t.Run(e.Name+" "+c.CommandPath(), func(t *testing.T) {
				t.Parallel()
				args := strings.Fields(c.CommandPath())[1:]
				args = append(args, map[string][]string{"control": {"CTL.S3.PUBLIC.001"}, "completion": {"bash"}, "gen-man": {t.TempDir()}, "diff": {"a", "b"}}[c.Name()]...)
				code, out := staveOut(t, sanitizeFixture, []string{e.Name + "=" + value}, args...)
				if code != 2 || !strings.Contains(out, "invalid "+e.Name) {
					t.Errorf("exit %d, want 2 and the variable's name:\n%s", code, out)
				}
			})
		}
	}
}

// Each variable gives the same result as its flag.
func TestVariablesDoWhatTheirFlagsDo(t *testing.T) {
	t.Parallel()
	const at = "2026-01-15T00:00:00Z"
	bucket := []string{"--control-id", "CTL.TEST.SHAPES.001", "--asset-id", "arn:aws:s3:::canary-phi-bucket"}
	for command, tc := range map[string]struct {
		args  []string
		flags []string // the flags to give as variables
	}{
		"apply":            {nil, []string{"observations", "controls", "format", "eval-time", "max-unsafe"}},
		"lint":             {nil, []string{"observations", "controls", "format", "eval-time", "max-unsafe"}},
		"diagnose":         {nil, []string{"observations", "controls", "format", "eval-time", "max-unsafe"}},
		"diagnose finding": {bucket, []string{"observations", "controls", "format", "eval-time", "max-unsafe"}},
		"diagnose bisect":  {bucket[:2], []string{"observations", "controls", "format", "eval-time"}},
		"diagnose trace": {[]string{"--control", "CTL.TEST.REGION.001", "--asset-id", bucket[3], "--observation", "obs/2026-01-11T000000Z.json"},
			[]string{"controls", "format"}},
		"diagnose control":     {[]string{"CTL.TEST.REGION.001"}, []string{"controls", "format"}},
		"diagnose fingerprint": {nil, []string{"controls", "format"}},
		"plan":                 {nil, []string{"observations", "controls", "format"}},
		"ci gate":              {nil, []string{"policy", "observations", "controls", "format", "eval-time", "max-unsafe"}},
		"diff":                 {[]string{"--drift"}, []string{"observations", "format"}},
		"exempt list":          {[]string{"--file", "acceptance.yaml"}, []string{"format"}},
	} {
		t.Run(command, func(t *testing.T) {
			t.Parallel()
			value := map[string]string{"observations": "obs", "controls": "./controls", "format": "json", "eval-time": at,
				"max-unsafe": "1h", "policy": "fail_on_overdue_upcoming"}
			base := append(strings.Fields(command), tc.args...)
			flags, vars := slices.Clone(base), []string(nil)
			for _, f := range tc.flags {
				flags = append(flags, "--"+f, value[f])
				i := slices.IndexFunc(env.All(), func(e env.Entry) bool { return e.Flag == f })
				if i < 0 {
					t.Fatalf("no variable stands for --%s", f)
				}
				vars = append(vars, env.All()[i].Name+"="+value[f])
			}
			wantCode, want := staveOut(t, sanitizeFixture, nil, flags...)
			code, got := staveOut(t, sanitizeFixture, vars, base...)
			if code != wantCode || got != want || wantCode == 2 || wantCode == 4 {
				t.Errorf("exit %d with flags, %d with variables\nflags:\n%.1500s\nvariables:\n%.1500s", wantCode, code, want, got)
			}
			// The flag wins.
			bad := make([]string, len(vars))
			for i, v := range vars {
				bad[i] = v[:strings.Index(v, "=")+1] + "bogus"
			}
			if code, got := staveOut(t, sanitizeFixture, bad, flags...); code != wantCode || got != want {
				t.Errorf("a variable beat a flag: exit %d, want %d\n%.1500s", code, wantCode, got)
			}
		})
	}
}

func TestMissingFolderInVariable(t *testing.T) {
	t.Parallel()
	bucket := []string{"--control-id", "CTL.TEST.REGION.001", "--asset-id", "x"}
	for command, args := range map[string][]string{
		"apply": nil, "lint": nil, "diagnose": nil, "plan": nil, "diagnose finding": bucket, "diagnose bisect": bucket[:2],
		"ci gate": {"--policy", "fail_on_overdue_upcoming"}, "diff": {"--drift"},
	} {
		all := append(strings.Fields(command), args...)
		t.Run(command, func(t *testing.T) {
			t.Parallel()
			if code, out := staveOut(t, sanitizeFixture, []string{"STAVE_OBSERVATIONS=nope"}, all...); code != 2 || !strings.Contains(out, "STAVE_OBSERVATIONS") || !strings.Contains(out, "nope") {
				t.Errorf("variable: exit %d, want 2 and its name:\n%s", code, out)
			}
			if code, out := staveOut(t, sanitizeFixture, nil, append(all, "--observations", "nope")...); code != 2 || !strings.Contains(out, "--observations") {
				t.Errorf("flag: exit %d, want 2 and its name:\n%s", code, out)
			}
			if command == "diff" || command == "plan" {
				return
			}
			if code, out := staveOut(t, sanitizeFixture, []string{"STAVE_CONTROLS=nope", "STAVE_OBSERVATIONS=obs"}, all...); code != 2 || !strings.Contains(out, "STAVE_CONTROLS") {
				t.Errorf("controls: exit %d, want 2 and the variable's name:\n%s", code, out)
			}
		})
	}
	t.Run("gate without the default folder", func(t *testing.T) {
		t.Parallel()
		if code, out := staveOut(t, t.TempDir(), nil, "ci", "gate", "--policy", "fail_on_overdue_upcoming"); code != 2 {
			t.Errorf("exit %d, want 2:\n%s", code, out)
		}
	})
}

// A variable that the chosen mode doesn't use changes nothing: people set it
// for all their commands.
func TestVariableThatTheModeDoesNotUse(t *testing.T) {
	t.Parallel()
	obs, err := filepath.Abs(filepath.Join(sanitizeFixture, "obs"))
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		vars []string
		args []string
	}{
		"plan services":   {[]string{"STAVE_OBSERVATIONS=nope"}, []string{"plan", "--services", "s3"}},
		"plan packs":      {[]string{"STAVE_OBSERVATIONS=nope"}, []string{"plan", "--packs"}},
		"lint one file":   {[]string{"STAVE_CONTROLS=nope", "STAVE_OBSERVATIONS=nope"}, []string{"lint", "--in", "obs/2026-01-11T000000Z.json"}},
		"lint acceptance": {[]string{"STAVE_CONTROLS=nope", "STAVE_OBSERVATIONS=nope"}, []string{"lint", "--exempt-file", "acceptance.yaml"}},
		"diff files": {[]string{"STAVE_CONTROLS=nope", "STAVE_OBSERVATIONS=nope", "STAVE_EVAL_TIME=2026-01-15T00:00:00Z", "STAVE_MAX_UNSAFE=1h"},
			[]string{"diff", "--drift", "obs/2026-01-09T000000Z.json", "obs/2026-01-11T000000Z.json"}},
		"diff folders": {[]string{"STAVE_FORMAT=json", "STAVE_OBSERVATIONS=nope"},
			[]string{"diff", obs, obs, "--controls", "./controls", "--eval-time", "2026-01-15T00:00:00Z"}},
		"exempt list text": {[]string{"STAVE_FORMAT=text"}, []string{"exempt", "list", "--file", "acceptance.yaml"}},
		"empty":            {[]string{"STAVE_FORMAT=", "STAVE_QUIET= ", "STAVE_EVAL_TIME="}, []string{"plan", "--packs"}},
		"scripts' own":     {[]string{"STAVE_BIN=x", "STAVE_DIR=x", "STAVE_REASON=x", "STAVE_VERSION=1", "STAVE_LOG_LEVEL=x", "STAVE_ROOT=x"}, []string{"version"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			wantCode, want := staveOut(t, sanitizeFixture, nil, tc.args...)
			code, got := staveOut(t, sanitizeFixture, tc.vars, tc.args...)
			if wantCode == 4 || code != wantCode || got != want {
				t.Errorf("exit %d, want %d and the same output\nwant:\n%.1000s\ngot:\n%.1000s", code, wantCode, want, got)
			}
		})
	}
}

func TestMisspelledVariableWarns(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]string{"STAVE_SANITISE": "STAVE_SANITIZE", "STAVE_OBSERVATION": "STAVE_OBSERVATIONS", "STAVE_FROMAT": "STAVE_FORMAT", "STAVE_PATHMODE": "STAVE_PATH_MODE"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			code, out := staveOut(t, sanitizeFixture, []string{name + "=1"}, "version")
			if code != 0 || !strings.Contains(out, name) || !strings.Contains(out, want+"?") {
				t.Errorf("exit %d, want 0 and a warning that names both:\n%s", code, out)
			}
		})
	}
}

func TestHelpNamesTheVariable(t *testing.T) {
	t.Parallel()
	app, err := cmd.NewApp()
	if err != nil {
		t.Fatal(err)
	}
	walkRunnable(app.Root, func(c *cobra.Command) {
		if text := c.Long + c.UsageString(); strings.Contains(text, "STAVE_*") {
			t.Errorf("%s: the help says STAVE_*", c.CommandPath())
		}
		for _, e := range env.All() {
			if f := c.Flags().Lookup(e.Flag); e.Flag != "" && f != nil && strings.Count(f.Usage, "(env: "+e.Name+")") != 1 {
				t.Errorf("%s --%s: the help doesn't say (env: %s) once: %s", c.CommandPath(), e.Flag, e.Name, f.Usage)
			}
		}
	})
}
