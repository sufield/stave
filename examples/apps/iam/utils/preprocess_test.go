package utils

import (
	"path/filepath"
	"testing"
)

func TestCheckRows(t *testing.T) {
	db, err := CreateDatabase(t.Context(), "sqlite3", filepath.Join(t.TempDir(), "empty.db"),
		`CREATE TABLE iam_user (account_id TEXT); CREATE TABLE iam_role (account_id TEXT);`)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := checkRows(t.Context(), db, "111122223333"); err == nil {
		t.Error("an empty collection was accepted")
	}
	if err := checkRows(t.Context(), db, ""); err == nil {
		t.Error("no account to check against was accepted")
	}
}
