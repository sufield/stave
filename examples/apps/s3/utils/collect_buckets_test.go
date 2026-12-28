package utils

import (
	"path/filepath"
	"strings"
	"testing"
)

// What Steampipe listed and what AWS says must be the same buckets.
func TestCheckBuckets(t *testing.T) {
	db, err := CreateDatabase(t.Context(), "sqlite3", filepath.Join(t.TempDir(), "list.db"), `
		CREATE TABLE s3_bucket (name TEXT); INSERT INTO s3_bucket VALUES ('a'), ('b');`)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, c := range []struct {
		inAWS  []string
		differ string // "" if it doesn't
	}{
		{[]string{"b", "a"}, ""},
		{[]string{"a", "b", "c"}, "c"}, // Steampipe didn't list it
		{[]string{"a"}, "b"},           // deleted since Steampipe listed it
		{nil, "a"},
	} {
		err := checkBuckets(t.Context(), db, c.inAWS)
		if c.differ == "" {
			if err != nil {
				t.Errorf("%v: %v", c.inAWS, err)
			}
			continue
		}
		if err == nil || !strings.HasPrefix(err.Error(), "bucket "+c.differ+" ") || !strings.Contains(err.Error(), "Run it again") {
			t.Errorf("%v: %v, want bucket %s", c.inAWS, err, c.differ)
		}
	}
}
