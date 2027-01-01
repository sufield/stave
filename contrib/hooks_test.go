package contrib_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// buildStave builds the real stave and returns a PATH that starts with it.
func buildStave(t *testing.T) string {
	t.Helper()
	bin := t.TempDir()
	if out, err := exec.Command("go", "build", "-o", filepath.Join(bin, "stave"), "../cmd/stave").CombinedOutput(); err != nil {
		t.Fatalf("build stave: %v\n%s", err, out)
	}
	return bin + ":" + os.Getenv("PATH")
}

// run executes the script in dir with only these variables set.
func run(t *testing.T, script, dir string, env ...string) (string, int) {
	t.Helper()
	path, err := filepath.Abs(script)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", path)
	cmd.Dir = dir
	cmd.Env = append([]string{"HOME=" + t.TempDir(), "GIT_CONFIG_NOSYSTEM=1"}, env...)
	out, err := cmd.CombinedOutput()
	if err != nil && cmd.ProcessState == nil {
		t.Fatal(err)
	}
	return string(out), cmd.ProcessState.ExitCode()
}

func write(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func observation(asset string) string {
	return `{"schema_version":"obs.v0.1","captured_at":"2026-01-02T00:00:00Z","source":"deployed","assets":[` + asset + `]}`
}

const (
	openBucket = `{"id":"b","type":"aws_s3_bucket","vendor":"aws","properties":{"storage":{"kind":"bucket","name":"b",
		"access":{"public_read":true},"controls":{"public_access_fully_blocked":false}}}}`
	bareBucket = `{"id":"b","type":"aws_s3_bucket","vendor":"aws","properties":{"storage":{"kind":"bucket","name":"b"}}}`
	// Has every field that its controls read, also those of the pack hipaa.
	safeAsset = `{"id":"att-dot-on","type":"aws_ebs_attachment","vendor":"aws","properties":{"compute":{"kind":"ebs_attachment","ebs":{"volume_id":"vol-0doton00001","delete_on_termination":true,"device_name":"/dev/sda1","instance_id":"i-0app0000001"}}}}`
)

// repo is a git repository with the observation staged.
func repo(t *testing.T, obs string) string {
	t.Helper()
	dir := t.TempDir()
	write(t, filepath.Join(dir, "observations", "2026-01-02T000000Z.json"), obs)
	for _, args := range [][]string{{"init", "-q"}, {"add", "observations"}} {
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	return dir
}

func TestPreCommitHook(t *testing.T) {
	path := "PATH=" + buildStave(t)
	for _, tc := range []struct {
		name, obs string
		env       []string
		blocked   bool
		says      string
	}{
		{"violations", observation(openBucket), []string{path}, true, "violations"},
		{"violations in a pack", observation(openBucket), []string{path, "STAVE_PRECOMMIT_PROFILE=hipaa"}, true, "violations"},
		{"no violations", observation(safeAsset), []string{path}, false, "no violations"},
		{"undecided", observation(bareBucket), []string{path}, true, "undecided"},
		{"wrong pack name", observation(safeAsset), []string{path, "STAVE_PRECOMMIT_PROFILE=nosuch"}, true, `unknown pack "nosuch"`},
		{"pack name with a command", observation(safeAsset), []string{path, "STAVE_PRECOMMIT_PROFILE=x; exit 0"}, true, "unknown pack"},
		{"broken observation", `{"schema_version":`, []string{path}, true, "can't evaluate"},
		{"stave not installed", observation(safeAsset), []string{"PATH=/usr/bin:/bin"}, true, "not installed"},
		{"git fails", observation(safeAsset), []string{path, "GIT_DIR=/nonexistent"}, true, "git"},
		{"skipped", observation(openBucket), []string{path, "STAVE_PRECOMMIT_SKIP=1"}, false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, code := run(t, "hooks/pre-commit", repo(t, tc.obs), tc.env...)
			if (code != 0) != tc.blocked {
				t.Errorf("exit %d, want blocked=%v\n%s", code, tc.blocked, out)
			}
			if !strings.Contains(out, tc.says) {
				t.Errorf("output doesn't say %q:\n%s", tc.says, out)
			}
		})
	}

	t.Run("nothing staged for stave", func(t *testing.T) {
		dir := t.TempDir()
		cmd := exec.Command("git", "init", "-q")
		cmd.Dir = dir
		if err := cmd.Run(); err != nil {
			t.Fatal(err)
		}
		if out, code := run(t, "hooks/pre-commit", dir, "PATH=/usr/bin:/bin"); code != 0 {
			t.Errorf("exit %d, want 0: a commit without observations doesn't need stave\n%s", code, out)
		}
	})
}

func TestAtlantisPostPlan(t *testing.T) {
	path := "PATH=" + buildStave(t)
	for _, tc := range []struct {
		name, obs, pack string
		code            int
		says            string
	}{
		{"violations in a pack", observation(openBucket), "hipaa", 1, "Violations detected"},
		{"no violations in a pack", observation(safeAsset), "hipaa", 0, "No violations found"},
		{"undecided in a pack", observation(bareBucket), "hipaa", 1, "indeterminate"},
		{"wrong pack name", observation(safeAsset), "nosuch", 1, "unknown pack"},
		{"no pack", observation(openBucket), "", 1, "Violations detected"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			write(t, filepath.Join(dir, "plan"), "plan")
			write(t, filepath.Join(dir, "obs.json"), tc.obs)
			write(t, filepath.Join(dir, "extract.sh"), `cp obs.json "$2/"`)
			out, code := run(t, "atlantis/stave-post-plan.sh", dir,
				path, "PLANFILE=plan", "STAVE_EXTRACTOR=sh extract.sh", "STAVE_PROFILE="+tc.pack)
			if code != tc.code || !strings.Contains(out, tc.says) {
				t.Errorf("exit %d, want %d and %q:\n%s", code, tc.code, tc.says, out)
			}
		})
	}
}
