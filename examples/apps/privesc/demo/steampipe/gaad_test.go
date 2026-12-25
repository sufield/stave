package steampipe

import (
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// TestCaptureMatchesGAAD checks a fresh capture against
// get-account-authorization-details, an independent read of the same IAM.
// It needs the emulator and the extension, and the CLI output on stdin:
//
//	demo/check-gaad.sh
func TestCaptureMatchesGAAD(t *testing.T) {
	if os.Getenv("PRIVESC_GAAD") != "-" || os.Getenv("PRIVESC_EXTENSION") == "" {
		t.Skip("run through demo/check-gaad.sh in the stave-labs copy of this app (workshop/emulator/apps/privesc)")
	}
	var g struct {
		UserDetailList []struct {
			Arn, UserName           string
			GroupList               []string
			AttachedManagedPolicies []struct{ PolicyArn string }
		}
		RoleDetailList []struct {
			Arn                     string
			AttachedManagedPolicies []struct{ PolicyArn string }
		}
		Policies []struct {
			Arn, DefaultVersionId string
			PolicyVersionList     []struct {
				VersionId string
				Document  json.RawMessage
			}
		}
	}
	b, err := io.ReadAll(os.Stdin)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &g); err != nil {
		t.Fatalf("stdin is not get-account-authorization-details JSON: %v", err)
	}

	db := capture(t)
	want := map[string][]string{} // principal ARN -> sorted attached policy ARNs
	groups := map[string][]string{}
	for _, u := range g.UserDetailList {
		want[u.Arn] = arns(u.AttachedManagedPolicies)
		groups[u.Arn] = slices.Sorted(slices.Values(u.GroupList))
	}
	for _, r := range g.RoleDetailList {
		want[r.Arn] = arns(r.AttachedManagedPolicies)
	}
	got := map[string][]string{}
	gotGroups := map[string][]string{}
	for _, q := range []string{`SELECT arn, attached_policy_arns, groups FROM iam_user`, `SELECT arn, attached_policy_arns, NULL FROM iam_role`} {
		rows, err := db.Query(q)
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var arn string
			var att, grp sql.NullString
			rows.Scan(&arn, &att, &grp)
			var a []string
			json.Unmarshal([]byte(att.String), &a)
			got[arn] = slices.Sorted(slices.Values(a))
			if grp.Valid {
				var gs []struct{ GroupName string }
				json.Unmarshal([]byte(grp.String), &gs)
				names := []string{}
				for _, x := range gs {
					names = append(names, x.GroupName)
				}
				gotGroups[arn] = slices.Sorted(slices.Values(names))
			}
		}
		rows.Close()
	}
	if !maps.EqualFunc(got, want, slices.Equal) {
		t.Errorf("principals or attachments differ:\n capture %v\n gaad    %v", got, want)
	}
	if !maps.EqualFunc(gotGroups, groups, slices.Equal) {
		t.Errorf("group membership differs:\n capture %v\n gaad    %v", gotGroups, groups)
	}

	docs := map[string]any{}
	for _, p := range g.Policies {
		for _, v := range p.PolicyVersionList {
			if v.VersionId == p.DefaultVersionId {
				docs[p.Arn] = decodeDocument(t, v.Document)
			}
		}
	}
	rows, err := db.Query(`SELECT arn, policy FROM iam_policy`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var arn, doc string
		rows.Scan(&arn, &doc)
		var d any
		json.Unmarshal([]byte(doc), &d)
		if w, ok := docs[arn]; !ok {
			t.Errorf("policy %s captured but not in GAAD", arn)
		} else if !jsonEqual(d, w) {
			t.Errorf("policy %s document differs:\n capture %s\n gaad    %v", arn, doc, w)
		}
		n++
	}
	t.Logf("compared %d principals, %d users' groups, %d policy documents", len(want), len(groups), n)
}

func arns(ps []struct{ PolicyArn string }) []string {
	out := []string{}
	for _, p := range ps {
		out = append(out, p.PolicyArn)
	}
	return slices.Sorted(slices.Values(out))
}

// decodeDocument accepts the document as an object (the CLI decodes it) or
// as the API's URL-encoded string.
func decodeDocument(t *testing.T, raw json.RawMessage) any {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		if u, err := url.QueryUnescape(s); err == nil {
			s = u
		}
		raw = json.RawMessage(s)
	}
	var d any
	if err := json.Unmarshal(raw, &d); err != nil {
		t.Fatalf("policy document: %v", err)
	}
	return d
}

func jsonEqual(a, b any) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}

func capture(t *testing.T) *sql.DB {
	t.Helper()
	p := filepath.Join(t.TempDir(), "s.db")
	cfg := Config{Endpoint: "https://127.0.0.1:9297", CredentialsFile: os.Getenv("AWS_SHARED_CREDENTIALS_FILE"),
		CABundle: os.Getenv("AWS_CA_BUNDLE"), Extension: os.Getenv("PRIVESC_EXTENSION")}
	if err := Capture(context.Background(), cfg, p); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite3", "file:"+p+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}
