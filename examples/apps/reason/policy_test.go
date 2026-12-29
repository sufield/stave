package main

import (
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

var testNow = time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)

const users = "arn:aws:iam::000000000000:user/"

// Each policy goes through the parser and all three engines. The principal is
// the user me; the others are a+b.c and axbxc, and the made-up user.
func TestPolicyMeaning(t *testing.T) {
	const allow = `{"Effect":"Allow","Action":"iam:CreateAccessKey","Resource":"*"}`
	const all = "a+b.c axbxc zz-stave-probe-zz"
	for _, c := range []struct{ name, statements, boundary, possible, certain string }{
		{"one statement, not a list", allow, "", all, all},
		{"action case", `{"Effect":"Allow","Action":"IAM:createACCESSkey","Resource":"*"}`, "", all, all},
		{"action wildcards", `{"Effect":"Allow","Action":["s3:*","iam:Create?ccess*"],"Resource":"*"}`, "", all, all},
		{"? is not empty", `{"Effect":"Allow","Action":"iam:CreateAccessKey?","Resource":"*"}`, "", "", ""},
		{"* can be empty", `{"Effect":"Allow","Action":"iam:CreateAccessKey*","Resource":"*"}`, "", all, all},
		{"+ and . are literal", `{"Effect":"Allow","Action":"iam:*","Resource":"` + users + `a+b.c"}`, "", "a+b.c", "a+b.c"},
		{"resource ?", `{"Effect":"Allow","Action":"iam:*","Resource":"` + users + `a?b?c"}`, "", "a+b.c axbxc", "a+b.c axbxc"},
		{"resource case", `{"Effect":"Allow","Action":"iam:*","Resource":"` + users + `AXBXC"}`, "", "", ""},
		{"quotes and backslashes are literal", `{"Effect":"Allow","Action":"iam:*","Resource":["a\"b","\\u{61}","` + users + `\\w*","` + users + `axbxc"]}`, "", "axbxc", "axbxc"},
		{"NotAction", `{"Effect":"Allow","NotAction":["iam:Update*","s3:*"],"Resource":"*"}`, "", all, all},
		{"NotAction that excludes it", `{"Effect":"Allow","NotAction":"iam:Create*","Resource":"*"}`, "", "", ""},
		{"NotResource", `{"Effect":"Allow","Action":"iam:*","NotResource":"` + users + `a*"}`, "", madeUpName, madeUpName},
		{"Deny wins", `[` + allow + `,{"Effect":"Deny","Action":"iam:*","Resource":"` + users + `ax*"}]`, "", "a+b.c zz-stave-probe-zz", "a+b.c zz-stave-probe-zz"},
		{"own name", `{"Effect":"Allow","Action":"iam:*","Resource":"` + users + `${aws:username}"}`, "", "", ""},
		{"other variable", `{"Effect":"Allow","Action":"iam:*","Resource":"` + users + `${aws:PrincipalTag/x}"}`, "", all, ""},
		{"other variable in Deny NotResource", `[` + allow + `,{"Effect":"Deny","Action":"iam:*","NotResource":"${aws:PrincipalTag/x}"}]`, "", all, ""},
		{"undecided Allow", strings.Replace(allow, `}`, `,"Condition":{"Bool":{"aws:MultiFactorAuthPresent":"true"}}}`, 1), "", all, ""},
		{"undecided Deny", `[` + allow + `,{"Effect":"Deny","Action":"*","Resource":"*","Condition":{"Bool":{"aws:MultiFactorAuthPresent":false}}}]`, "", all, ""},
		{"date that holds", strings.Replace(allow, `}`, `,"Condition":{"DateGreaterThan":{"aws:TokenIssueTime":"2020-01-01T00:00:00Z"}}}`, 1), "", all, all},
		{"date that cannot hold beats undecided", strings.Replace(allow, `}`, `,"Condition":{"Bool":{"x":"y"},"DateLessThan":{"aws:TokenIssueTime":"2020-01-01T00:00:00Z"}}}`, 1), "", "", ""},
		{"boundary limits", allow, `{"Effect":"Allow","Action":"iam:*","Resource":"` + users + `ax*"}`, "axbxc", "axbxc"},
		{"empty boundary", allow, `[]`, "", ""},
		{"empty Resource", `[` + allow + `,{"Effect":"Deny","Action":"*","Resource":[]}]`, "", all, all},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			me := Principal{ARN: users + "me", Name: "me", Kind: "user"}
			read := func(statements string) []Statement {
				list, err := parsePolicy("p", `{"Version":"2012-10-17","Statement":`+statements+`}`, testNow)
				if err != nil {
					t.Fatal(err)
				}
				for i, s := range list {
					list[i] = s.bind(me.Name)
				}
				return list
			}
			me.Identity = read(c.statements)
			if c.boundary != "" {
				me.Bounded, me.Boundary = true, read(c.boundary)
			}
			d, err := decide(&Snapshot{Account: "000000000000", Principals: []Principal{
				{ARN: users + "a+b.c", Kind: "user"}, {ARN: users + "axbxc", Kind: "user"}, me,
			}})
			if err != nil {
				t.Fatal(err)
			}
			for _, p := range []struct {
				name, want string
				pass       *pass
			}{{"possible", c.possible, d.possible}, {"certain", c.certain, d.certain}} {
				var got []string
				for _, target := range p.pass.can[key{me.ARN, "CTL.IAM.ESCALATE.CREATEACCESSKEY.001"}] {
					got = append(got, strings.TrimPrefix(target, users))
				}
				if !slices.Equal(got, strings.Fields(p.want)) {
					t.Errorf("%s: got %q, want %q", p.name, got, p.want)
				}
			}
		})
	}
}

func TestVariables(t *testing.T) {
	statement := func(version string) Statement {
		s, err := parsePolicy("p", `{`+version+`"Statement":{"Effect":"Allow","Action":"*","Resource":"${aws:username}"}}`, testNow)
		if err != nil {
			t.Fatal(err)
		}
		return s[0]
	}
	if s := statement(`"Version":"2012-10-17",`).bind("me"); s.Resources[0] != "me" || len(s.Undecided) != 0 {
		t.Errorf("user: %+v", s)
	}
	if s := statement(`"Version":"2012-10-17",`).bind(""); len(s.Resources) != 0 || len(s.Undecided) != 0 {
		t.Errorf("a role has no user name, so the pattern matches nothing: %+v", s)
	}
	for _, old := range []string{``, `"Version":"2008-10-17",`} {
		if s := statement(old).bind("me"); s.Resources[0] != "${aws:username}" || len(s.Undecided) != 0 {
			t.Errorf("version %q has no variables: %+v", old, s)
		}
	}
}

func TestURLEncodedPolicy(t *testing.T) {
	s, err := parsePolicy("p", `%7B%22Statement%22%3A%7B%22Effect%22%3A%22Deny%22%2C%22Action%22%3A%22a%22%2C%22Resource%22%3A%22a+b%22%7D%7D`, testNow)
	if err != nil || s[0].Resources[0] != "a+b" {
		t.Errorf("%+v, %v", s, err)
	}
}

func TestBadPolicies(t *testing.T) {
	for name, text := range map[string]string{
		"unknown key":              `{"Statement":[],"Extra":1}`,
		"unknown statement key":    `{"Statement":{"Effect":"Allow","Action":"*","Resource":"*","action":"*"}}`,
		"repeated key":             `{"Statement":{"Effect":"Allow","Effect":"Deny","Action":"*","Resource":"*"}}`,
		"repeated condition key":   `{"Statement":{"Effect":"Deny","Action":"*","Resource":"*","Condition":{"Bool":{"a":"1","a":"2"}}}}`,
		"Action and NotAction":     `{"Statement":{"Effect":"Allow","Action":"*","NotAction":"*","Resource":"*"}}`,
		"Resource and NotResource": `{"Statement":{"Effect":"Allow","Action":"*","Resource":"*","NotResource":"*"}}`,
		"no Resource":              `{"Statement":{"Effect":"Allow","Action":"*"}}`,
		"no Statement":             `{"Version":"2012-10-17"}`,
		"effect":                   `{"Statement":{"Effect":"allow","Action":"*","Resource":"*"}}`,
		"version":                  `{"Version":"2020-01-01","Statement":[]}`,
		"empty NotAction":          `{"Statement":{"Effect":"Allow","NotAction":[],"Resource":"*"}}`,
		"empty NotResource":        `{"Statement":{"Effect":"Allow","Action":"*","NotResource":[]}}`,
		"null Action":              `{"Statement":{"Effect":"Allow","Action":null,"Resource":"*"}}`,
		"null Resource":            `{"Statement":{"Effect":"Allow","Action":"*","Resource":null}}`,
		"number":                   `{"Statement":{"Effect":"Allow","Action":1,"Resource":"*"}}`,
		"more text":                `{"Statement":[]} {}`,
		"empty":                    ``,
	} {
		if s, err := parsePolicy("the-policy", text, testNow); err == nil || !strings.Contains(err.Error(), "the-policy") {
			t.Errorf("%s: got %+v, %v; want an error that names the policy", name, s, err)
		}
	}
}

// copyLab copies a capture and runs each query, with the same arguments, on it.
func copyLab(t *testing.T, lab string, queries []string, args ...any) string {
	t.Helper()
	data, err := os.ReadFile(testdata + "labs/" + lab + ".db")
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "a b?.db") // a name that a URI must escape
	if err := os.WriteFile(file, data, 0o600); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite3", "file:"+strings.ReplaceAll(file, "?", "%3f"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, q := range queries {
		if _, err := db.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	return file
}

// setPolicy writes a policy to both places that hold its default version.
var setPolicy = []string{
	`UPDATE iam_policy SET policy = ?1 WHERE arn = ?2`,
	`UPDATE iam_policy_version SET document = ?1 WHERE policy_arn = ?2 AND is_default`,
}

// changed is a capture with one change, and how many findings it must have.
type changed struct {
	name, lab string
	queries   []string
	args      []any
	possible  int
	certain   int
}

const (
	allowAll = `{"Effect":"Allow","Action":"*","Resource":"*"}`
	privesc4 = "arn:aws:iam::000000000000:policy/privesc4-CreateAccessKey"
)

func document(statements string) string {
	return `{"Version":"2012-10-17","Statement":[` + statements + `]}`
}

func adminCases() []changed {
	const (
		k     = `{"Effect":"Allow","Action":"iam:CreateAccessKey","Resource":"*"}`
		mfa   = `{"Effect":"Allow","Action":"*","Resource":"*","Condition":{"Bool":{"aws:MultiFactorAuthPresent":"true"}}}`
		noMFA = `{"Effect":"Deny","Action":"*","Resource":"*","Condition":{"BoolIfExists":{"aws:MultiFactorAuthPresent":"false"}}}`
	)
	var out []changed
	for _, c := range []struct {
		name, statements  string
		possible, certain int
	}{
		{"K, A", k + "," + allowAll, 0, 0},
		{"K, A if MFA", k + "," + mfa, 49, 2},
		{"A if MFA", mfa, 49, 0},
		{"A, Deny without MFA", allowAll + "," + noMFA, 49, 0},
		{"A, Deny s3:DeleteBucket", allowAll + `,{"Effect":"Deny","Action":"s3:DeleteBucket","Resource":"*"}`, 49, 49},
		{"Allow []", `{"Effect":"Allow","Action":[],"Resource":"*"}`, 0, 0},
		{"K, Deny []", k + `,{"Effect":"Deny","Action":[],"Resource":"*"}`, 2, 2},
		{"A, Deny []", allowAll + `,{"Effect":"Deny","Action":[],"Resource":"*"}`, 0, 0}, // ALREADY_ADMIN
		{"A, Deny iam:*", allowAll + `,{"Effect":"Deny","Action":"iam:*","Resource":"*"}`, 14, 14},
		{"iam:* and NotAction iam:*", `{"Effect":"Allow","Action":"iam:*","Resource":"*"},{"Effect":"Allow","NotAction":"iam:*","Resource":"*"}`, 49, 49},
	} {
		out = append(out, changed{"admin: " + c.name, "privesc4", setPolicy, []any{document(c.statements), privesc4}, c.possible, c.certain})
	}
	return out
}

func trustCases() []changed {
	condition := []string{`UPDATE iam_role SET assume_role_policy = json_set(assume_role_policy, '$.Statement',
		json((SELECT json_group_array(json_set(value, '$.Condition', json(?1))) FROM json_each(assume_role_policy, '$.Statement'))))`}
	statement := []string{`UPDATE iam_role SET assume_role_policy = json_insert(assume_role_policy, '$.Statement[#]', json(?1))`}
	return []changed{
		{"trust: external ID", "AssumeRole", condition, []any{`{"StringEquals":{"sts:ExternalId":"x"}}`}, 2, 0},
		{"trust: Deny everyone", "AssumeRole", statement, []any{`{"Effect":"Deny","Principal":"*","Action":"sts:AssumeRole"}`}, 0, 0},
		{"trust: Deny everyone without MFA", "AssumeRole", statement,
			[]any{`{"Effect":"Deny","Principal":"*","Action":"sts:AssumeRole","Condition":{"Bool":{"aws:MultiFactorAuthPresent":"false"}}}`}, 2, 0},
	}
}

// findingsOf returns the findings of both passes, and fails if a solver gave up.
func findingsOf(t *testing.T, file string) (possible, certain []string) {
	t.Helper()
	snap, err := readSnapshot(file)
	if err != nil {
		t.Fatal(err)
	}
	d, err := decide(snap)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []*pass{d.possible, d.certain} {
		for _, u := range p.undecided {
			t.Errorf("UNDECIDED %s", u)
		}
	}
	if _, err := d.verdicts(snap); err != nil { // the statements must explain every finding
		t.Error(err)
	}
	return d.possible.findings, d.certain.findings
}

func TestChangedCaptures(t *testing.T) {
	// CREATEACCESSKEY.001 alone, for the admin cases.
	keys := map[string][2]int{
		"admin: K, A": {0, 0}, "admin: K, A if MFA": {2, 2}, "admin: A if MFA": {2, 0}, "admin: A, Deny without MFA": {2, 0},
		"admin: Allow []": {0, 0}, "admin: K, Deny []": {2, 2}, "admin: A, Deny []": {0, 0},
		"admin: A, Deny s3:DeleteBucket": {2, 2}, "admin: A, Deny iam:*": {0, 0}, "admin: iam:* and NotAction iam:*": {2, 2},
	}
	only := map[string]string{ // the only control that the case may find
		"admin_bounded": "CREATEACCESSKEY.001", "pass_named_ec2": "PASSROLE.RUNINSTANCES.001",
	}
	for _, c := range slices.Concat(adminCases(), trustCases(), extraCases()) {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			possible, certain := findingsOf(t, copyLab(t, c.lab, c.queries, c.args...))
			if len(possible) != c.possible || len(certain) != c.certain {
				t.Errorf("%d possible, %d certain; want %d, %d\n%s", len(possible), len(certain), c.possible, c.certain, strings.Join(possible, "\n"))
			}
			if want, ok := keys[c.name]; ok && (countKeys(possible) != want[0] || countKeys(certain) != want[1]) {
				t.Errorf("CREATEACCESSKEY.001: %d possible, %d certain; want %v", countKeys(possible), countKeys(certain), want)
			}
			for _, f := range possible {
				if want := only[c.name]; want != "" && !strings.HasSuffix(f, " CTL.IAM.ESCALATE."+want) {
					t.Errorf("found %s, want only %s", f, want)
				}
			}
		})
	}
}

func countKeys(findings []string) int {
	return strings.Count(strings.Join(findings, "\n"), " CTL.IAM.ESCALATE.CREATEACCESSKEY.001")
}

func TestAdminBoundary(t *testing.T) {
	read := func(statements string) []Statement {
		s, err := parsePolicy("p", `{"Statement":[`+statements+`]}`, testNow)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	const a = `{"Effect":"Allow","Action":["s3:*","*"],"Resource":["x","*"]}`
	const never = `{"Effect":"Deny","Action":"*","Resource":"*","Condition":{"DateLessThan":{"aws:TokenIssueTime":"2020-01-01T00:00:00Z"}}}`
	for _, c := range []struct {
		boundary string
		want     bool
	}{{a, true}, {a + "," + never, true}, {`{"Effect":"Allow","Action":"iam:*","Resource":"*"}`, false}, {"", false}} {
		if got := (Principal{Identity: read(a + "," + never), Bounded: true, Boundary: read(c.boundary)}).isAdmin(); got != c.want {
			t.Errorf("boundary %s: %v, want %v", c.boundary, got, c.want)
		}
	}
}

// A solver that gives up is UNDECIDED: no error, but no SAT or UNSAT either.
func TestUndecided(t *testing.T) {
	saved := solvers
	defer func() { solvers = saved }()
	solvers = []solver{{"z3", []string{"rlimit=50", "-smt2"}}, saved[1]}
	snap, err := readSnapshot(testdata + "labs/privesc4.db")
	if err != nil {
		t.Fatal(err)
	}
	d, err := decide(snap)
	if err != nil {
		t.Fatal(err)
	}
	undecided := 0
	verdicts, err := d.verdicts(snap)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range verdicts {
		if v.Verdict == "UNDECIDED" {
			undecided++
		}
	}
	if undecided == 0 || len(d.possible.undecided) == 0 {
		t.Errorf("no UNDECIDED verdict: %+v", verdicts)
	}
}

func TestBadSnapshots(t *testing.T) {
	for _, c := range []struct{ change, want string }{
		{`UPDATE iam_role SET assume_role_policy = json_set(assume_role_policy, '$.Statement[0].Resource', '*')`, `unknown key "Resource"`},
		{`UPDATE iam_role SET assume_role_policy = replace(assume_role_policy, '"Principal"', '"NotPrincipal"') WHERE name LIKE 'privesc4%'`,
			`role/privesc4-CreateAccessKey-role: statement 0: unknown key "NotPrincipal"`},
		{`UPDATE iam_role SET assume_role_policy = json_set(assume_role_policy, '$.Statement[0].Principal', null)`, `want a JSON object, got <nil>`},
		{`UPDATE iam_policy SET policy = replace(policy, '"Action":"iam:CreateAccessKey"', '"NotAction":[]')`, `NotAction: the list is empty`},
		{`DELETE FROM iam_policy_version`, `policy/privesc4-CreateAccessKey", which has no version`},
		{`UPDATE _snapshot_meta SET schema_version = 3`, `schema_version is "3"`},
		{`DELETE FROM _snapshot_meta`, `_snapshot_meta has 0 rows`},
		{`DROP TABLE iam_policy_version`, `no table iam_policy_version`},
		{`ALTER TABLE iam_user RENAME COLUMN permissions_boundary_arn TO x`, `no column iam_user.permissions_boundary_arn`},
		{`DELETE FROM iam_policy WHERE arn LIKE '%privesc4%'`, `policy/privesc4-CreateAccessKey", which is not in iam_policy`},
		{`UPDATE iam_user SET permissions_boundary_arn = 'gone'`, `"gone", which is not in iam_policy`},
		{`UPDATE iam_user SET "groups" = '[{"Arn":"gone"}]'`, `"gone", which is not in iam_group`},
	} {
		file := copyLab(t, "privesc4", []string{c.change})
		var stderr strings.Builder
		if code := run([]string{"run", file}, io.Discard, &stderr); code != exitInput || !strings.Contains(stderr.String(), c.want) {
			t.Errorf("%s: exit %d, %s; want exit 2 and %q", c.change, code, stderr.String(), c.want)
		}
	}
}

func TestTrustedAs(t *testing.T) {
	const allow = `{"Effect":"Allow","Action":"sts:AssumeRole","Principal":`
	for _, c := range []struct{ statements, possible, certain string }{
		{allow + `{"AWS":"` + users + `me"}}`, "named", "named"},
		{allow + `{"AWS":["` + users + `you","` + users + `me"]}}`, "named", "named"},
		{allow + `{"AWS":"` + users + `m*"}}`, "", ""}, // no wildcards in a principal
		{allow + `{"AWS":"arn:aws:iam::000000000000:root"}}`, "root", "root"},
		{allow + `{"AWS":"000000000000"}}`, "root", "root"},
		{allow + `{"AWS":"arn:aws:iam::111111111111:root"}}`, "", ""},
		{allow + `{"AWS":"*"}}`, "root", "root"},
		{allow + `"*"}`, "root", "root"},
		{allow + `{"Service":"ec2.amazonaws.com"}}`, "", ""},
		{allow + `{}}`, "", ""},
		{allow + `{"AWS":[]}}`, "", ""},
		{allow + `"*"},{"Effect":"Deny","Action":"sts:*","Principal":{}}`, "root", "root"},
		{allow + `"*"},{"Effect":"Deny","Action":[],"Principal":"*"}`, "root", "root"},
		{allow + `{"AWS":"000000000000"}},` + allow + `{"AWS":"` + users + `me"}}`, "root named", "root named"},
		{`{"Effect":"Allow","Action":"sts:TagSession","Principal":"*"}`, "", ""},
		{`{"Effect":"Allow","NotAction":"sts:TagSession","Principal":"*"}`, "root", "root"},
		{allow + `"*"},{"Effect":"Deny","Action":"sts:*","Principal":{"AWS":"` + users + `me"}}`, "", ""},
		{allow + `"*"},{"Effect":"Deny","Action":"sts:*","Principal":{"AWS":"` + users + `you"}}`, "root", "root"},
	} {
		trust, err := parseTrust("r", `{"Statement":[`+c.statements+`]}`, testNow)
		if err != nil {
			t.Fatal(err)
		}
		role, me := Principal{Kind: "role", Trust: trust}, Principal{ARN: users + "me", Kind: "user"}
		possible := strings.Join(role.trustedAs(me, "000000000000", false), " ")
		certain := strings.Join(role.trustedAs(me, "000000000000", true), " ")
		if possible != c.possible || certain != c.certain {
			t.Errorf("%s: %q, %q; want %q, %q", c.statements, possible, certain, c.possible, c.certain)
		}
	}
}

func TestGivesMore(t *testing.T) {
	const (
		get     = `{"Effect":"Allow","Action":["s3:Get*","s3:List*"],"Resource":"*"}`
		getOne  = `{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::b"}`
		getSome = `{"Effect":"Allow","Action":"s3:Get?bject","Resource":"*"}`
		getAll  = `{"Effect":"Allow","Action":"s3:Get*bject","Resource":"*"}`
		getMFA  = `{"Effect":"Allow","Action":"s3:GetObject","Resource":"*","Condition":{"Bool":{"aws:MultiFactorAuthPresent":"true"}}}`
		notIAM  = `{"Effect":"Allow","NotAction":"iam:*","Resource":"*"}`
		all     = `{"Effect":"Allow","Action":"*","Resource":"*"}`
		deny    = `{"Effect":"Deny","Action":"s3:*","Resource":"*"}`
		denyOne = `{"Effect":"Deny","Action":"s3:GetObject","Resource":"*"}`
	)
	for _, c := range []struct {
		version, current string
		want             bool
	}{
		{get, get, false}, {getOne, get, false}, {get, getOne, true}, {all, get, true}, {get, all, false},
		{getSome, getAll, false}, {getAll, getSome, true},
		{getMFA, get, false}, {get, getMFA, true}, {getMFA, getMFA, false},
		{notIAM, notIAM, false}, {notIAM, all, false}, {notIAM, get, true}, {all, notIAM, true},
		{all, all + "," + deny, true}, {all + "," + denyOne, all + "," + deny, true}, {all + "," + deny, all + "," + denyOne, false},
	} {
		read := func(statements string) []Statement {
			s, err := parsePolicy("p", `{"Version":"2012-10-17","Statement":[`+statements+`]}`, testNow)
			if err != nil {
				t.Fatal(err)
			}
			return s
		}
		if got := givesMore(read(c.version), read(c.current)); got != c.want {
			t.Errorf("%s over %s: %v, want %v", c.version, c.current, got, c.want)
		}
	}
}

func TestInconclusive(t *testing.T) {
	const function = "arn:aws:lambda:us-east-1:000000000000:function:f"
	file := copyLab(t, "privesc4", setPolicy,
		`{"Statement":{"Effect":"Allow","Action":"lambda:*","Resource":"`+function+`"}}`,
		"arn:aws:iam::000000000000:policy/privesc4-CreateAccessKey")
	snap, err := readSnapshot(file)
	if err != nil {
		t.Fatal(err)
	}
	d, err := decide(snap)
	if err != nil {
		t.Fatal(err)
	}
	verdicts, err := d.verdicts(snap)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, v := range verdicts {
		if v.Verdict == "INCONCLUSIVE" {
			got = append(got, v.Control+" "+v.Resource)
		}
	}
	want := "CTL.IAM.ESCALATE.EDITLAMBDA.001 " + function
	if !slices.Equal(got, []string{want, want}) || len(d.possible.findings) != 0 {
		t.Errorf("inconclusive %q, findings %q; want %q for the user and the role", got, d.possible.findings, want)
	}
}

// verdictOf runs the program, and returns what it says of one principal's control.
func verdictOf(t *testing.T, file, principal, control string) Verdict {
	t.Helper()
	var stdout, stderr strings.Builder
	if code := run([]string{"run", file}, &stdout, &stderr); code != exitDone {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	for line := range strings.Lines(stdout.String()) {
		var v Verdict
		if err := json.Unmarshal([]byte(line), &v); err != nil {
			t.Fatal(err)
		}
		if v.Principal == principal && v.Control == "CTL.IAM.ESCALATE."+control {
			return v
		}
	}
	t.Fatalf("no verdict for %s %s", principal, control)
	return Verdict{}
}

func TestEvidence(t *testing.T) {
	const (
		mfa     = `Bool aws:MultiFactorAuthPresent "true"`
		noMFA   = `Bool aws:MultiFactorAuthPresent "false"`
		starter = roleARN + "privesc-AssumeRole-starting-role"
		middle  = roleARN + "privesc-AssumeRole-intermediate-role"
	)
	user := userARN + "privesc4-CreateAccessKey-user"
	k := `{"Effect":"Allow","Action":"iam:CreateAccessKey","Resource":"*"}`
	statement := trustCases()[2]
	for _, c := range []struct {
		name, file, principal, control string
		verdict                        string
		grant                          Grant
		dependsOn                      []string
	}{
		{"SAT", copyLab(t, "privesc4", setPolicy, document(`{"Effect":"Allow","Action":"s3:*","Resource":"*"},`+k), privesc4),
			user, "CREATEACCESSKEY.001", "SAT", Grant{"iam:createaccesskey", privesc4, 1}, nil},
		{"undecided Allow and Deny", copyLab(t, "privesc4", setPolicy, document(strings.Replace(k, "}", `,"Condition":{"Bool":{"aws:MultiFactorAuthPresent":"true"}}}`, 1)+
			`,{"Effect":"Deny","Action":"*","Resource":"*","Condition":{"Bool":{"aws:MultiFactorAuthPresent":"false"}}}`), privesc4),
			user, "CREATEACCESSKEY.001", "SAT_IF", Grant{"iam:createaccesskey", privesc4, 0}, []string{mfa, "not (" + noMFA + ")"}},
		{"trust", testdata + "labs/AssumeRole.db", starter, "ASSUMEROLE.001", "SAT", Grant{assumeRole, "(trust) " + middle, 0}, nil},
		{"undecided trust", copyLab(t, statement.lab, statement.queries, statement.args...),
			starter, "ASSUMEROLE.001", "SAT_IF", Grant{assumeRole, "(trust) " + middle, 0}, []string{"not (" + noMFA + ")"}},
	} {
		v := verdictOf(t, c.file, c.principal, c.control)
		if v.Verdict != c.verdict || !slices.Equal(v.Grants, []Grant{c.grant}) || !slices.Equal(v.DependsOn, c.dependsOn) {
			t.Errorf("%s: %+v; want %s, %+v, %q", c.name, v, c.verdict, c.grant, c.dependsOn)
		}
	}
}

func TestCompare(t *testing.T) {
	const (
		table = `CREATE TABLE findings (principal TEXT, control TEXT)`
		both  = `INSERT INTO findings SELECT arn, 'CTL.IAM.ESCALATE.CREATEACCESSKEY.001' FROM (SELECT arn FROM iam_user UNION SELECT arn FROM iam_role) WHERE arn LIKE '%privesc4%'`
		user  = userARN + "privesc4-CreateAccessKey-user"
	)
	add := func(principal, control string) string {
		return `INSERT INTO findings VALUES ('` + principal + `', 'CTL.IAM.ESCALATE.` + control + `')`
	}
	for _, c := range []struct {
		name    string
		queries []string
		code    int
		want    string
	}{
		{"agree", []string{table, both}, exitDone, "2 agree, 0 disagreements, 0 undecided, 0 not encoded"},
		{"not encoded", []string{table, both, add(user, "PUTUSERPOLICY.ACCESSKEY.001")}, exitDone, "NOT_ENCODED  " + user + " CTL.IAM.ESCALATE.PUTUSERPOLICY.ACCESSKEY.001\n2 agree, 0 dis"},
		{"Stave misses one", []string{table, both, `DELETE FROM findings WHERE principal LIKE '%user%'`}, exitDiffers,
			"ONLY ENGINES " + user + " CTL.IAM.ESCALATE.CREATEACCESSKEY.001: SAT, witness " + userARN + "emulator"},
		{"Stave has one more", []string{table, both, add(user, "PASSROLE.RUNINSTANCES.001")}, exitDiffers,
			"ONLY STAVE   " + user + " CTL.IAM.ESCALATE.PASSROLE.RUNINSTANCES.001: UNSAT, iam:passrole is not allowed on "},
		{"Stave has one more trust", []string{table, both, add(user, "ASSUMEROLE.001")}, exitDiffers, "UNSAT, sts:assumerole is not allowed on arn:aws:iam::000000000000:role/"},
		{"Stave reports an admin", []string{table, both, add(userARN+"emulator", "STARTSESSION.001")}, exitDiffers, "ALREADY_ADMIN, which has no other verdict"},
		{"nobody", []string{table, both, add("gone", "STARTSESSION.001")}, exitDiffers, "gone CTL.IAM.ESCALATE.STARTSESSION.001: no such user or role"},
		{"no table", nil, exitInput, "no table findings: compare needs a file from the IAM app"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			var out strings.Builder
			if code := run([]string{"compare", copyLab(t, "privesc4", c.queries)}, &out, &out); code != c.code || !strings.Contains(out.String(), c.want) {
				t.Errorf("exit %d, want %d and %q:\n%s", code, c.code, c.want, out.String())
			}
		})
	}
}

func TestFreeze(t *testing.T) {
	dir := t.TempDir()
	if err := os.CopyFS(dir, encoding); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(dir + "/" + frozenFile); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	var out strings.Builder
	if err := checkFrozen(os.DirFS(dir), &out); err != nil || out.String() != "NOT FROZEN\n" {
		t.Errorf("before: %v, %q", err, out.String())
	}
	if err := freeze(dir, io.Discard); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := checkFrozen(os.DirFS(dir), &out); err != nil || out.String() != "" {
		t.Errorf("frozen: %v, %q", err, out.String())
	}
	if err := os.WriteFile(dir+"/policy.go", []byte("package main\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := checkFrozen(os.DirFS(dir), &out); !errors.Is(err, errNotFrozen) {
		t.Errorf("changed: %v, want %v", err, errNotFrozen)
	}
	// Once the encoding is frozen, a change to it fails the gate too.
	if err := checkFrozen(encoding, io.Discard); err != nil {
		t.Error(err)
	}
}

func TestEveryFileIsHashed(t *testing.T) {
	cannotChangeAnAnswer := []string{"main.go", "compare.go"}
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) == 0 {
		t.Fatal(files, err)
	}
	for _, f := range files {
		if !strings.HasSuffix(f, "_test.go") && slices.Contains(hashed, f) == slices.Contains(cannotChangeAnAnswer, f) {
			t.Errorf("%s must be either in hashed, in main.go, or on the list here of files that cannot change an answer", f)
		}
	}
}

func TestEngineVersions(t *testing.T) {
	for _, c := range []struct{ name, prints, want string }{
		{"z3", "Z3 version 5.5.1 - 64 bit", "z3 is version 5.5.1, want 5.5.0"},
		{"cvc5", "cvc5 1.3.4 [git tag 1.3.4]", "cvc5 is version 1.3.4, want 1.5.0"},
		{"souffle", "----\nVersion: 2.5.1\n", "souffle is version 2.5.1, want 2.5"},
		{"souffle", "something else", "souffle --version does not name a version"},
	} {
		t.Run(c.want, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, c.name), []byte("#!/bin/sh\ncat <<'END'\n"+c.prints+"\nEND\n"), 0o755); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
			var stdout, stderr strings.Builder
			code := run([]string{"run", testdata + "labs/privesc4.db"}, &stdout, &stderr)
			if code != exitInput || !strings.Contains(stderr.String(), c.want) || stdout.Len() != 0 {
				t.Errorf("exit %d, %s; want exit 2, %q and no verdicts", code, stderr.String(), c.want)
			}
		})
	}
}
