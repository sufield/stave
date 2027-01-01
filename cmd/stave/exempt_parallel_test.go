package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// Every command that says it saved an entry has saved it, also when 50 of them
// change the file at once. Each kind of command is among them.
func TestExemptAtTheSameTimeLosesNothing(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	file := filepath.Join(dir, "a.yaml")
	const reason = "--reason r --file a.yaml "
	acknowledge := "exempt acknowledge --control-id CTL.S3.PUBLIC.001 --approver a --expires 2099-01-01 " + reason
	if code, out := staveOut(t, dir, nil, strings.Fields(acknowledge+"--asset-id revoked")...); code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}

	want := map[string]string{"exempt remove --id CTL.S3.PUBLIC.001@revoked --file a.yaml": "status: revoked"}
	for i := range 49 {
		id := fmt.Sprintf("asset-%02d", i)
		switch i % 3 {
		case 0:
			want[acknowledge+"--asset-id "+id] = "asset_id: " + id
		case 1:
			want["exempt except --control-id CTL.S3.PUBLIC.001 "+reason+"--asset-id "+id] = "asset_id: " + id
		case 2:
			want["exempt asset "+reason+"--pattern "+id] = "asset_pattern: " + id
		}
	}
	var wg sync.WaitGroup
	for args := range want {
		wg.Go(func() {
			if code, out := staveOut(t, dir, nil, strings.Fields(args)...); code != 0 {
				t.Errorf("stave %s: exit %d: %s", args, code, out)
			}
		})
	}
	wg.Wait()

	saved := readFile(t, file)
	for args, entry := range want {
		if strings.Count(saved, entry+"\n") != 1 {
			t.Errorf("lost: stave %s", args)
		}
	}
	if left, err := filepath.Glob(file + "?*"); err != nil || len(left) != 0 {
		t.Errorf("files left behind: %v, %v", left, err)
	}
}

// A lock that stays, for example after a crash, stops the command. It names the
// file to delete, and the acceptance file keeps its content.
func TestExemptSaysWhichLockIsInTheWay(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	file := filepath.Join(dir, "a.yaml")
	writeFile(t, file, []byte("schema_version: \"1\"\n"))
	writeFile(t, file+".lock", nil)
	start := time.Now()
	code, out := staveOut(t, dir, nil, strings.Fields("exempt asset --pattern p --reason r --file a.yaml")...)
	if code != 2 || !strings.Contains(out, "a.yaml.lock") || !strings.Contains(out, "delete") {
		t.Errorf("exit %d, want 2 and the lock file to delete:\n%s", code, out)
	}
	if took := time.Since(start); took > time.Minute {
		t.Errorf("it waited %s", took)
	}
	if got := readFile(t, file); got != "schema_version: \"1\"\n" {
		t.Errorf("the file changed: %s", got)
	}
	if _, err := os.Stat(file + ".lock"); err != nil {
		t.Errorf("the lock of another command was removed: %v", err)
	}
}

// ci baseline save --force replaces the file in one step, so commands at the
// same time can't mix their output.
func TestBaselineSaveAtTheSameTime(t *testing.T) {
	t.Parallel()
	dir := filteredReports(t)
	saveReport(t, dir, "public", "full.json", "--include-atomic")
	saveReport(t, dir, "missing", "none.json", "--include-atomic")
	base := filepath.Join(dir, "base.json")
	writeFile(t, base, []byte("old"))
	// Keep the old file open: Linux may give a deleted file's number to a new one,
	// and os.SameFile would then take the new file for the old one.
	old, err := os.Open(base)
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()
	before, err := old.Stat()
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := range 20 {
		in := []string{"full.json", "none.json"}[i%2]
		wg.Go(func() {
			if code, out := staveOut(t, dir, nil, "ci", "baseline", "save", "--in", in, "--out", "base.json", "--force"); code != 0 {
				t.Errorf("exit %d: %s", code, out)
			}
		})
	}
	wg.Wait()
	after, err := os.Stat(base)
	if err != nil {
		t.Fatal(err)
	}
	if os.SameFile(before, after) {
		t.Error("the file was overwritten in place")
	}
	if code, out := staveOut(t, dir, nil, "ci", "baseline", "check", "--in", "full.json", "--baseline", "base.json", "--fail-on-new=false"); code != 0 {
		t.Errorf("the saved baseline can't be read: exit %d: %s", code, out)
	}
	if left, err := filepath.Glob(filepath.Join(dir, "*base.json?*")); err != nil || len(left) != 0 {
		t.Errorf("files left behind: %v, %v", left, err)
	}
}
