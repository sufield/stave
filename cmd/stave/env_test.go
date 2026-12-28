package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// staveOut runs the program and returns its exit code and everything it prints.
func staveOut(t *testing.T, dir string, vars []string, args ...string) (int, string) {
	t.Helper()
	c := staveCmd(t, dir, vars, args...)
	out, _ := c.CombinedOutput()
	return c.ProcessState.ExitCode(), string(out)
}

var traceCanary = []string{"diagnose", "trace", "--controls", "./controls", "--control", "CTL.TEST.SHAPES.001",
	"--observation", "obs/2026-01-11T000000Z.json", "--asset-id", "arn:aws:s3:::canary-phi-bucket"}

func TestSanitizeVariable(t *testing.T) {
	t.Parallel()
	for value, masked := range map[string]bool{"1": true, "true": true, "YES": true, "on": true, "0": false, "no": false, "": false} {
		t.Run("value "+value, func(t *testing.T) {
			t.Parallel()
			code, out := staveOut(t, sanitizeFixture, []string{"STAVE_SANITIZE=" + value}, traceCanary...)
			if code != 0 || strings.Contains(out, "canary") == masked {
				t.Errorf("exit %d, want masked %t:\n%s", code, masked, out)
			}
		})
	}
	t.Run("the flag wins", func(t *testing.T) {
		t.Parallel()
		code, out := staveOut(t, sanitizeFixture, []string{"STAVE_SANITIZE=1"}, append(traceCanary, "--sanitize=false")...)
		if code != 0 || !strings.Contains(out, "canary") {
			t.Errorf("exit %d, want the real name:\n%s", code, out)
		}
	})
	for _, args := range [][]string{traceCanary, {"version"}, {"exempt", "list"}} {
		t.Run("bad value "+args[0], func(t *testing.T) {
			t.Parallel()
			code, out := staveOut(t, sanitizeFixture, []string{"STAVE_SANITIZE=maybe"}, args...)
			if code != 2 || !strings.Contains(out, "STAVE_SANITIZE") || strings.Contains(out, "canary") {
				t.Errorf("exit %d, want 2 and the variable's name:\n%s", code, out)
			}
		})
	}
	t.Run("shell completion still works", func(t *testing.T) {
		t.Parallel()
		if code, out := staveOut(t, sanitizeFixture, []string{"STAVE_SANITIZE=maybe"}, "__complete", "ex"); code != 0 || !strings.Contains(out, "exempt") {
			t.Errorf("exit %d:\n%s", code, out)
		}
	})
}

func TestPathModeVariable(t *testing.T) {
	t.Parallel()
	dir, err := filepath.Abs(filepath.Join(sanitizeFixture, "obs"))
	if err != nil {
		t.Fatal(err)
	}
	args := []string{"apply", "-f", "json", "--controls", "./controls", "--eval-time", "2026-01-15T00:00:00Z", "--observations", dir}
	for name, tc := range map[string]struct {
		vars []string
		args []string
		full bool
	}{
		"default":       {nil, args, false},
		"flag":          {nil, append([]string{"--path-mode=full"}, args...), true},
		"variable":      {[]string{"STAVE_PATH_MODE=full"}, args, true},
		"flag wins":     {[]string{"STAVE_PATH_MODE=full"}, append([]string{"--path-mode=base"}, args...), false},
		"variable base": {[]string{"STAVE_PATH_MODE=base"}, args, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			code, out := staveOut(t, sanitizeFixture, tc.vars, tc.args...)
			if code != 3 || strings.Contains(out, dir) != tc.full {
				t.Errorf("exit %d, want the whole path %t:\n%s", code, tc.full, out)
			}
		})
	}
	code, out := staveOut(t, sanitizeFixture, []string{"STAVE_PATH_MODE=long"}, args...)
	if code != 2 || !strings.Contains(out, "STAVE_PATH_MODE") {
		t.Errorf("exit %d, want 2 and the variable's name:\n%s", code, out)
	}
}

// An error that comes before the flags are read is masked too, and never
// repeats a word that the user typed.
func TestSanitizeMasksTypedWords(t *testing.T) {
	t.Parallel()
	const word = "canary-bucket"
	for name, args := range map[string][]string{
		"command":          {word},
		"extra word":       {"apply", word},
		"format":           {"apply", "--format", word},
		"format with =":    {"apply", "--format=" + word},
		"short format":     {"lint", "-f" + word},
		"duration":         {"apply", "--max-unsafe", word},
		"time":             {"apply", "--eval-time", word},
		"policy":           {"ci", "gate", "--policy", word},
		"unknown flag":     {"apply", "--" + word},
		"unknown letter":   {"apply", "-Z" + word},
		"path mode":        {"version", "--path-mode", word},
		"quoted by Go":     {"apply", word + `"x\y`},
		"folder":           {"apply", "--observations", word},
		"list":             {"apply", "--controls", "builtin," + word},
		"other sanitize":   {"apply", "--sanitize=" + word},
		"after two dashes": {"apply", "--", word},
	} {
		for _, at := range []string{"first", "last"} {
			t.Run(name+" "+at, func(t *testing.T) {
				t.Parallel()
				all := append(slices.Clone(args), "--sanitize")
				if at == "first" {
					all = append([]string{"--sanitize"}, args...)
				}
				code, out := staveOut(t, sanitizeFixture, nil, all...)
				if code != 2 || strings.Contains(out, "canary") {
					t.Errorf("exit %d, want 2 and no typed word:\n%s", code, out)
				}
			})
		}
	}
	t.Run("off", func(t *testing.T) {
		t.Parallel()
		code, out := staveOut(t, sanitizeFixture, []string{"STAVE_SANITIZE=1"}, "apply", word, "--sanitize=false")
		if code != 2 || !strings.Contains(out, word) {
			t.Errorf("exit %d, want the typed word:\n%s", code, out)
		}
	})
}

// No folder name is in an error, its fix or a log line, however the path is
// written.
func TestSanitizeMasksEveryFolder(t *testing.T) {
	t.Parallel()
	root := filepath.Join(t.TempDir(), "canary root")
	if err := os.MkdirAll(filepath.Join(root, "canary corp", "sub"), 0o750); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(root, "canary corp", "bad.json"), []byte("{"))
	for name, path := range map[string]string{
		"relative":     "canary-corp/nope",
		"deep":         "canary-corp/canary-team/nope",
		"parent":       "../canary-corp/nope",
		"dot":          "./canary-corp/../nope",
		"spaces":       "canary corp/canary team/nope",
		"bad file":     "canary corp",
		"absolute":     filepath.Join(root, "canary corp"),
		"absolute sub": filepath.Join(root, "canary corp", "nope"),
		"Windows":      `C:\Users\canary corp\nope`,
	} {
		for command, args := range map[string][]string{
			"apply":    {"apply", "--observations", path},
			"controls": {"apply", "--controls", path},
			"lint":     {"lint", "--observations", path},
			"lint in":  {"lint", "--in", path},
			"trace":    {"diagnose", "trace", "--control", "CTL.S3.PUBLIC.001", "--asset-id", "x", "--observation", path},
			"diff":     {"diff", path, path},
			"gate":     {"ci", "gate", "--in", path},
			"plan":     {"plan", "--observations", path},
		} {
			t.Run(command+" "+name, func(t *testing.T) {
				t.Parallel()
				code, out := staveOut(t, root, nil, append(args, "--sanitize", "--log-level", "debug")...)
				if code == 0 || strings.Contains(out, "canary") {
					t.Errorf("exit %d, want an error without folders:\n%s", code, out)
				}
			})
		}
	}
}

func TestDiffFollowsPathMode(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	eval, _ := staveCmd(t, sanitizeFixture, nil, "apply", "--observations", "obs", "--controls", "./controls", "--eval-time", "2026-01-15T00:00:00Z", "-f", "json").Output()
	file := filepath.Join(dir, "eval.json")
	writeFile(t, file, eval)
	for mode, full := range map[string]bool{"base": false, "full": true} {
		for _, flags := range [][]string{nil, {"--sanitize"}} {
			_, out := staveOut(t, sanitizeFixture, nil, append([]string{"diff", file, file, "--path-mode", mode}, flags...)...)
			if !strings.Contains(out, "eval.json") || strings.Contains(out, dir) != full {
				t.Errorf("--path-mode %s %v: want the whole path %t:\n%s", mode, flags, full, out)
			}
		}
	}
}
