package utils

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// A failed collection must leave nothing that looks like a snapshot.
func TestFailedCollectionLeavesNoFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "account.db")
	ext := filepath.Join(dir, "ext") // not a real extension
	if err := os.WriteFile(ext, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	c := Connection{Endpoint: "https://127.0.0.1:1", Account: "111122223333", Region: "r", Retries: 1}
	if _, _, err := Collect(context.Background(), c, Steampipe{Extension: ext}, path, "", nil); err == nil {
		t.Error("collected without Steampipe")
	}
	if _, err := os.Stat(path); err == nil {
		t.Error("a database was left behind")
	}
}
