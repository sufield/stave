package utils

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckRows(t *testing.T) {
	db, err := CreateDatabase(t.Context(), "sqlite3", filepath.Join(t.TempDir(), "empty.db"), `CREATE TABLE s3_bucket (account_id TEXT)`)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	const account = "111122223333"
	if err := checkRows(t.Context(), db, account); err == nil || !strings.HasPrefix(err.Error(), "0 buckets collected") {
		t.Errorf("an empty collection: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO s3_bucket VALUES (?)`, account); err != nil {
		t.Fatal(err)
	}
	for account, want := range map[string]string{"": "no account", "999999999999": "refusing: "} {
		if err := checkRows(t.Context(), db, account); err == nil || !strings.HasPrefix(err.Error(), want) {
			t.Errorf("in %q: %v, want %q", account, err, want)
		}
	}
	if err := checkRows(t.Context(), db, account); err != nil {
		t.Error(err)
	}
}
