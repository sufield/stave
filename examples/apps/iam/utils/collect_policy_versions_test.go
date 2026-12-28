package utils

import (
	"maps"
	"path/filepath"
	"strings"
	"testing"
)

// What Steampipe listed and what AWS says must be the same, item by item.
func TestCheckLists(t *testing.T) {
	db, err := CreateDatabase(t.Context(), "sqlite3", filepath.Join(t.TempDir(), "lists.db"), `
		CREATE TABLE iam_user (arn, "groups", inline_policies, attached_policy_arns);
		CREATE TABLE iam_group (arn, inline_policies, attached_policy_arns);
		INSERT INTO iam_user VALUES ('user/a', '[{"GroupName":"g"}]', '[{"PolicyName":"p"}]', '["policy/x"]'), ('user/none', NULL, NULL, NULL);
		INSERT INTO iam_group VALUES ('group/g', '[{"PolicyName":"p"}]', '["policy/x"]');`)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	same := map[access]bool{
		{"user/a", ""}: true, {"user/a", "group g"}: true, {"user/a", "inline policy p"}: true, {"user/a", "attached policy policy/x"}: true,
		{"user/none", ""}: true,
		{"group/g", ""}:   true, {"group/g", "inline policy p"}: true, {"group/g", "attached policy policy/x"}: true,
	}
	if err := checkLists(t.Context(), db, maps.Clone(same)); err != nil {
		t.Errorf("no difference: %v", err)
	}
	for _, a := range []access{
		{"user/a", "group g2"}, {"user/a", "inline policy p2"}, {"user/a", "attached policy policy/y"},
		{"group/g", "inline policy p2"}, {"group/g", "attached policy policy/y"}, {"user/new", ""},
	} {
		more := maps.Clone(same)
		more[a] = true
		wantDifferent(t, checkLists(t.Context(), db, more), a)
	}
	for a := range same { // gone since Steampipe listed it
		less := maps.Clone(same)
		delete(less, a)
		wantDifferent(t, checkLists(t.Context(), db, less), a)
	}
}

func wantDifferent(t *testing.T, err error, a access) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), a.arn+" ") || !strings.Contains(err.Error(), a.item) || !strings.Contains(err.Error(), "Run it again") {
		t.Errorf("%v: %v", a, err)
	}
}
