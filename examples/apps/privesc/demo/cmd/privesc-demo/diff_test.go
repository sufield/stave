package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/sufield/transform/iam"
)

// TestDifferential feeds iam-lean's transform and the Go transform the same
// snapshot and compares the sets of open (principal, escalation field).
// Each .db is exported, in t.TempDir(), as the AWS CLI JSON files the old
// labs captured, which is what iam-lean reads. Every disagreement must match
// a ruling in testdata/rulings.json, and every ruling must be used.
// Needs the iam-lean binary (PRIVESC_IAM_LEAN); skipped without it.
func TestDifferential(t *testing.T) {
	bin := os.Getenv("PRIVESC_IAM_LEAN")
	if bin == "" {
		t.Skip("PRIVESC_IAM_LEAN not set")
	}
	if _, err := os.Stat(bin); err != nil {
		t.Skipf("iam-lean transform: %v", err)
	}
	var rulings []struct {
		Side, Principal, Field, Ruling string
		re, fieldRE                    *regexp.Regexp
		used                           int
	}
	b, err := os.ReadFile("../../testdata/rulings.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &rulings); err != nil {
		t.Fatal(err)
	}
	for i := range rulings {
		// Principal and field are regular expressions; "*" as field means any.
		rulings[i].re = regexp.MustCompile("^(?:" + rulings[i].Principal + ")$")
		f := rulings[i].Field
		if f == "*" {
			f = ".*"
		}
		rulings[i].fieldRE = regexp.MustCompile("^(?:" + f + ")$")
	}
	dbs, _ := filepath.Glob("../../testdata/labs/*.db")
	unexplained, disagreements := 0, 0
	for _, path := range dbs {
		lab := strings.TrimSuffix(filepath.Base(path), ".db")
		goSide, leanSide := goFields(t, path), leanFields(t, bin, path)
		for _, d := range diff(goSide, leanSide) {
			disagreements++
			matched := false
			for i, r := range rulings {
				if r.Side == d.side && r.re.MatchString(d.name) && r.fieldRE.MatchString(d.field) {
					rulings[i].used++
					matched = true
					break
				}
			}
			if !matched {
				unexplained++
				t.Errorf("%s: unexplained: only %s says %s %s", lab, d.side, d.name, d.field)
			}
		}
	}
	for _, r := range rulings {
		if r.used == 0 {
			t.Errorf("ruling never used: %s %s %s", r.Side, r.Principal, r.Field)
		}
	}
	t.Logf("%d snapshots, %d disagreements, %d unexplained", len(dbs), disagreements, unexplained)
}

type disagreement struct{ side, name, field string }

// diff returns (principal, field) pairs open on one side only; names are the
// last ARN segment.
func diff(goSide, leanSide map[string]bool) []disagreement {
	var out []disagreement
	for k := range goSide {
		if !leanSide[k] {
			n, f, _ := strings.Cut(k, " ")
			out = append(out, disagreement{"go", n, f})
		}
	}
	for k := range leanSide {
		if !goSide[k] {
			n, f, _ := strings.Cut(k, " ")
			out = append(out, disagreement{"lean", n, f})
		}
	}
	sort.Slice(out, func(i, j int) bool { return fmt.Sprint(out[i]) < fmt.Sprint(out[j]) })
	return out
}

func name(arn string) string { return arn[strings.LastIndex(arn, "/")+1:] }

func goFields(t *testing.T, path string) map[string]bool {
	t.Helper()
	db := openRO(t, path)
	s, err := iam.Transform(context.Background(), db, iam.Options{})
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]bool{}
	rows, err := db.Query(`SELECT arn FROM iam_user UNION ALL SELECT arn FROM iam_role`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var arn string
		rows.Scan(&arn)
		for _, f := range s.Fields(arn) {
			out[name(arn)+" "+f] = true
		}
	}
	return out
}

func openRO(t *testing.T, path string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite3", "file:"+path+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

// leanFields exports the snapshot as CLI JSON, runs iam-lean's transform and
// reads back the open escalation fields.
func leanFields(t *testing.T, bin, path string) map[string]bool {
	t.Helper()
	raw, obs := t.TempDir(), t.TempDir()
	exportCLI(t, openRO(t, path), raw)
	cmd := exec.Command(bin, raw, obs, "--account-id", "000000000000")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("iam-lean transform: %v\n%s", err, out)
	}
	files, _ := filepath.Glob(filepath.Join(obs, "*.json"))
	if len(files) == 0 {
		t.Fatal("iam-lean wrote no snapshot")
	}
	out := map[string]bool{}
	for _, f := range files {
		var env struct {
			Assets []struct {
				ID         string
				Properties struct {
					Identity struct {
						Escalation map[string]json.RawMessage
					}
				}
			}
		}
		b, _ := os.ReadFile(f)
		if err := json.Unmarshal(b, &env); err != nil {
			t.Fatal(err)
		}
		for _, a := range env.Assets {
			for field, v := range a.Properties.Identity.Escalation {
				var x struct{ Present bool }
				if json.Unmarshal(v, &x) == nil && x.Present {
					out[name(a.ID)+" "+field] = true
				}
			}
		}
	}
	return out
}

// exportCLI writes the files the old CLI capture wrote (workspace/bishopfox
// Step 2), plus role and group inline policies, which iam-lean also reads.
func exportCLI(t *testing.T, db *sql.DB, dir string) {
	t.Helper()
	write := func(file string, v any) {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, file), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	type attached struct{ PolicyName, PolicyArn string }
	type inline struct {
		PolicyName     string
		PolicyDocument json.RawMessage
	}
	attachedOf := func(arnsJSON sql.NullString) []attached {
		var arns []string
		json.Unmarshal([]byte(arnsJSON.String), &arns)
		out := []attached{}
		for _, a := range arns {
			out = append(out, attached{name(a), a})
		}
		return out
	}
	inlineOf := func(js sql.NullString) []inline {
		var in []inline
		json.Unmarshal([]byte(js.String), &in)
		return in
	}
	rows := func(q string) *sql.Rows {
		r, err := db.Query(q)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	var users, roles, groups []map[string]any
	docs := map[string]bool{}
	r := rows(`SELECT arn, name, inline_policies, attached_policy_arns FROM iam_user`)
	for r.Next() {
		var arn, n string
		var in, at sql.NullString
		r.Scan(&arn, &n, &in, &at)
		users = append(users, map[string]any{"UserName": n, "Arn": arn})
		var names []string
		for _, p := range inlineOf(in) {
			names = append(names, p.PolicyName)
			write("user-policy-"+n+"-"+p.PolicyName+".json", map[string]any{"UserName": n, "PolicyName": p.PolicyName, "PolicyDocument": p.PolicyDocument})
		}
		write("user-inline-"+n+".json", map[string]any{"PolicyNames": names})
		a := attachedOf(at)
		write("user-attached-"+n+".json", map[string]any{"AttachedPolicies": a})
		for _, p := range a {
			docs[p.PolicyArn] = true
		}
	}
	r.Close()
	r = rows(`SELECT arn, name, assume_role_policy, inline_policies, attached_policy_arns FROM iam_role`)
	for r.Next() {
		var arn, n string
		var trust, in, at sql.NullString
		r.Scan(&arn, &n, &trust, &in, &at)
		roles = append(roles, map[string]any{"RoleName": n, "Arn": arn, "AssumeRolePolicyDocument": json.RawMessage(nullJSON(trust))})
		for _, p := range inlineOf(in) {
			write("role-policy-"+n+"-"+p.PolicyName+".json", map[string]any{"RoleName": n, "PolicyName": p.PolicyName, "PolicyDocument": p.PolicyDocument})
		}
		a := attachedOf(at)
		write("role-detail-"+n+".json", map[string]any{"AttachedPolicies": a})
		for _, p := range a {
			docs[p.PolicyArn] = true
		}
	}
	r.Close()
	r = rows(`SELECT arn, name, inline_policies FROM iam_group`)
	for r.Next() {
		var arn, n string
		var in sql.NullString
		r.Scan(&arn, &n, &in)
		groups = append(groups, map[string]any{"GroupName": n, "Arn": arn})
		var names []string
		for _, p := range inlineOf(in) {
			names = append(names, p.PolicyName)
			write("group-policy-"+n+"-"+p.PolicyName+".json", map[string]any{"GroupName": n, "PolicyName": p.PolicyName, "PolicyDocument": p.PolicyDocument})
		}
		write("group-inline-"+n+".json", map[string]any{"PolicyNames": names})
	}
	r.Close()
	r = rows(`SELECT arn, name, policy FROM iam_policy`)
	for r.Next() {
		var arn, n string
		var doc sql.NullString
		r.Scan(&arn, &n, &doc)
		if docs[arn] && doc.Valid { // the CLI capture fetched attached policies only
			write("policy-doc-"+n+".json", map[string]any{"PolicyVersion": map[string]any{"Document": json.RawMessage(doc.String), "VersionId": "v1", "IsDefaultVersion": true}})
		}
	}
	r.Close()
	write("iam_users.json", map[string]any{"Users": users})
	write("iam_roles.json", map[string]any{"Roles": roles})
	write("iam_groups.json", map[string]any{"Groups": groups})
	write("iam_password_policy.json", map[string]any{})
}

func nullJSON(s sql.NullString) string {
	if !s.Valid || s.String == "" {
		return "null"
	}
	return s.String
}
