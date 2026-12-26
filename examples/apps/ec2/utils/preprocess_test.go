package utils

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckRows(t *testing.T) {
	db, err := CreateDatabase(t.Context(), "sqlite3", filepath.Join(t.TempDir(), "empty.db"),
		`CREATE TABLE ec2_instance (account_id TEXT, state TEXT)`)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	const account = "111122223333"
	if err := checkRows(t.Context(), db, account); err == nil || !strings.HasPrefix(err.Error(), "0 instances collected") {
		t.Errorf("an empty collection: %v", err)
	}
	for _, c := range []struct{ state, account, want string }{
		{"terminated", account, "1 instances collected, 1 of them terminated"},
		{"running", "", "no account"},
		{"running", "999999999999", "refusing: "},
	} {
		if _, err := db.Exec(`DELETE FROM ec2_instance; INSERT INTO ec2_instance VALUES (?, ?)`, account, c.state); err != nil {
			t.Fatal(err)
		}
		if err := checkRows(t.Context(), db, c.account); err == nil || !strings.HasPrefix(err.Error(), c.want) {
			t.Errorf("%s in %q: %v, want %q", c.state, c.account, err, c.want)
		}
	}
}
