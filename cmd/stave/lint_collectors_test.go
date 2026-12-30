package main

import (
	"path/filepath"
	"strings"
	"testing"
)

// lintFolder lints a folder with one file per entry of files, all captured at
// the same time, and returns the output and the exit code.
func lintFolder(t *testing.T, flags []string, files ...string) (string, int) {
	t.Helper()
	dir := t.TempDir()
	for i, assets := range files {
		writeFile(t, filepath.Join(dir, string(rune('a'+i))+".json"), []byte(
			`{"schema_version":"obs.v0.1","captured_at":"2026-01-01T00:00:00Z","source":"deployed","assets":[`+assets+`]}`))
	}
	args := append([]string{"lint", "--all", "--eval-time", "2026-01-02T00:00:00Z", "--observations", dir}, flags...)
	out, exit := runStave(t, args...)
	return string(out), exit
}

func lintBucket(id, publicRead string) string {
	return `{"id":"` + id + `","type":"aws_s3_bucket","vendor":"aws","properties":{"storage":{"kind":"bucket","access":{"public_read":` + publicRead + `}}}}`
}

// Several collectors can write one file each for the same moment.
func TestLintAcceptsOneFilePerCollector(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("runs the stave binary")
	}
	for name, files := range map[string][]string{
		"different assets":        {lintBucket("one", "true"), lintBucket("two", "true")},
		"one asset, same content": {lintBucket("one", "true"), lintBucket("one", "true") + "," + lintBucket("two", "true")},
	} {
		if out, exit := lintFolder(t, nil, files...); exit != 0 || strings.Contains(out, "DUPLICATE_TIMESTAMP") {
			t.Errorf("%s: exit %d, want 0 and no DUPLICATE_TIMESTAMP\n%s", name, exit, out)
		}
	}
	if out, exit := lintFolder(t, nil, lintBucket("one", "true"), lintBucket("one", "false")); exit != 2 {
		t.Errorf("one asset, different content: exit %d, want 2\n%s", exit, out)
	}
}

// A field that wasn't collected makes its controls undecided. That is no error
// in the snapshot, so lint lists it and passes. A wrong type is an error.
func TestLintContractFailsOnlyOnWrongTypes(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("runs the stave binary")
	}
	check := []string{"--check", "collector-contract", "--fix-hints"}
	out, exit := lintFolder(t, check, lintBucket("one", "true"))
	if exit != 0 || !strings.Contains(out, "storage.access.public_list — not collected") {
		t.Errorf("fields not collected: exit %d, want 0 and the list of the fields\n%s", exit, out)
	}
	if out, exit := lintFolder(t, check, lintBucket("one", `"yes"`)); exit != 2 {
		t.Errorf("wrong type: exit %d, want 2\n%s", exit, out)
	}
}
