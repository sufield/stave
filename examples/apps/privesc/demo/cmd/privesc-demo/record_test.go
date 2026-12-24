package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sufield/evidence"
	"github.com/sufield/stave/examples/apps/privesc/contract"
	"github.com/sufield/transform/iam"
)

// copyFixture copies the saved privesc4 snapshot into a temp folder, so
// tests that edit it never touch the saved file.
func copyFixture(t *testing.T) (dir, src string) {
	t.Helper()
	b, err := os.ReadFile(fixture)
	if err != nil {
		t.Fatal(err)
	}
	dir = t.TempDir()
	src = filepath.Join(dir, "snapshot.db")
	if err := os.WriteFile(src, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return dir, src
}

func openRW(t *testing.T, path string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite3", "file:"+path+"?mode=rw")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func noFiles(t *testing.T, paths ...string) {
	t.Helper()
	for _, p := range paths {
		if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s exists", p)
		}
	}
}

// Stave on the recorded bytes gives the same findings as evaluate on the capture.
func TestRecord_SameFindings(t *testing.T) {
	dir, src := copyFixture(t)
	dst := filepath.Join(dir, "evidence.db")
	if code, _, stderr := runMain(t, "record", src, dst); code != 0 {
		t.Fatalf("record: exit %d: %s", code, stderr)
	}
	code, out, stderr := runMain(t, "evaluate", src)
	if code != 0 {
		t.Fatalf("evaluate: exit %d: %s", code, stderr)
	}
	m := regexp.MustCompile(`(?m)^(\d+) findings$`).FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("no findings count in:\n%s", out)
	}
	want, _ := strconv.Atoi(m[1])

	db := openRO(t, dst)
	_, obs, err := evidence.Get(context.Background(), db, "iam.snapshot")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		CapturedAt time.Time `json:"captured_at"`
	}
	if err := json.Unmarshal(obs, &doc); err != nil {
		t.Fatal(err)
	}
	got, err := findings(context.Background(), obs, doc.CapturedAt)
	if err != nil {
		t.Fatal(err)
	}
	if want == 0 || len(got) != want {
		t.Errorf("recorded snapshot gives %d findings, evaluate gives %d (want equal and above 0)", len(got), want)
	}
}

// A capture missing a table is refused by name, and nothing is left behind.
func TestRecord_MissingTable(t *testing.T) {
	dir, src := copyFixture(t)
	if _, err := openRW(t, src).Exec(`DROP TABLE iam_role`); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(dir, "evidence.db")
	code, _, stderr := runMain(t, "record", src, dst)
	if code == 0 || !strings.Contains(stderr, "iam_role") {
		t.Errorf("exit %d, stderr %q: want a failure naming iam_role", code, stderr)
	}
	noFiles(t, dst, dst+".partial")
}

// An asset without vendor fails the snapshot check inside Derive, so
// nothing is recorded.
func TestRecord_InvalidSnapshot(t *testing.T) {
	dir, src := copyFixture(t)
	ctx := context.Background()
	db := openRO(t, src)
	noVendor := func(ctx context.Context, db *sql.DB) ([]byte, error) {
		_, obs, err := contract.Transform(ctx, db, iam.Options{})
		if err != nil {
			return nil, err
		}
		var doc map[string]any
		if err := json.Unmarshal(obs, &doc); err != nil {
			return nil, err
		}
		delete(doc["assets"].([]any)[0].(map[string]any), "vendor")
		return json.Marshal(doc)
	}
	dst := filepath.Join(dir, "evidence.db")
	err := evidence.Create(ctx, db, dst, snapshotArtifact(noVendor))
	if err == nil || !strings.Contains(err.Error(), "vendor") {
		t.Errorf("got %v, want a refusal naming vendor", err)
	}
	noFiles(t, dst, dst+".partial")
}

// Changing a user's policies inside evidence.db makes verify report it stale.
func TestVerify_EditedPolicy(t *testing.T) {
	dir, src := copyFixture(t)
	dst := filepath.Join(dir, "evidence.db")
	if code, _, stderr := runMain(t, "record", src, dst); code != 0 {
		t.Fatalf("record: exit %d: %s", code, stderr)
	}
	if code, out, stderr := runMain(t, "verify", dst); code != 0 || !strings.HasPrefix(out, "ok ") {
		t.Fatalf("verify before the edit: exit %d, %q %s", code, out, stderr)
	}
	if _, err := openRW(t, dst).Exec(`UPDATE iam_user SET attached_policy_arns = '[]' WHERE name = 'privesc4-CreateAccessKey-user'`); err != nil {
		t.Fatal(err)
	}
	code, _, stderr := runMain(t, "verify", dst)
	if code != 2 || !strings.Contains(stderr, evidence.ErrStale.Error()) {
		t.Errorf("exit %d, stderr %q: want 2 and %q", code, stderr, evidence.ErrStale)
	}
}
