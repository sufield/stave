package pipeline

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	remediation "github.com/sufield/remediation/iam"
	"github.com/sufield/stave/pkg/stave"
	contract "github.com/sufield/transform"
	"github.com/sufield/transform/iam"

	"github.com/sufield/stave/examples/apps/iam/utils"
)

const collector = "arn:aws:iam::111122223333:user/admin"

// evaluateSample runs Run's steps after collect on testdata/sample.sql changed by edit.
func evaluateSample(t *testing.T, edit string) (*sql.DB, []stave.Finding, error) {
	t.Helper()
	ctx := t.Context()
	sample, err := os.ReadFile("testdata/sample.sql")
	if err != nil {
		t.Fatal(err)
	}
	db, err := utils.CreateDatabase(ctx, "sqlite3", filepath.Join(t.TempDir(), "sample.db"), schema)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if _, err := db.Exec(string(sample) + edit); err != nil {
		return db, nil, err
	}
	findings, err := analyze(ctx, db, utils.Settings{ControlPrefix: "CTL.IAM.ESCALATE."}, "111122223333", collector)
	return db, findings, err
}

// file is the path of db's database.
func file(t *testing.T, db *sql.DB) (path string) {
	t.Helper()
	if err := db.QueryRow(`SELECT file FROM pragma_database_list WHERE name = 'main'`).Scan(&path); err != nil {
		t.Fatal(err)
	}
	return path
}

// screen is what make demo prints.
func screen(t *testing.T, db *sql.DB) string {
	t.Helper()
	var b bytes.Buffer
	if err := utils.PrintReport(t.Context(), &b, file(t, db)); err != nil {
		t.Fatal(err)
	}
	readable(t, b.String())
	return b.String()
}

// readable checks a screen: no ARN or control ID, and 80 columns, commands aside.
func readable(t *testing.T, text string) {
	t.Helper()
	t.Log("\n" + text)
	for line := range strings.Lines(text) {
		if strings.HasPrefix(line, "     aws ") {
			continue
		}
		if len(strings.TrimSuffix(line, "\n")) > 80 || strings.Contains(line, "arn:") || strings.Contains(line, "CTL.") {
			t.Errorf("not readable: %s", line)
		}
	}
}

// howToFix returns the details view: everything the screen leaves out.
func howToFix(t *testing.T, db *sql.DB) string {
	t.Helper()
	var got string
	if err := db.QueryRow(`SELECT group_concat(line, char(10)) FROM details`).Scan(&got); err != nil {
		t.Fatal(err)
	}
	t.Log(got)
	return got
}

func TestSample(t *testing.T) {
	db, _, err := evaluateSample(t, "")
	if err != nil {
		t.Fatal(err)
	}
	// A finding without evidence must still be in the report.
	if _, err := db.Exec(`INSERT INTO findings VALUES ('zed', 'CTL.X', 'low', 'A title', '')`); err != nil {
		t.Fatal(err)
	}
	var got, contract, advice string
	if err := db.QueryRow(`SELECT (SELECT group_concat(line, char(10)) FROM details), (SELECT json FROM contract),
		(SELECT advice FROM findings WHERE principal LIKE '%alice')`).Scan(&got, &contract, &advice); err != nil {
		t.Fatal(err)
	}
	const arn = "arn:aws:iam::111122223333:"
	want := "  CRITICAL  " + arn + "user/alice  CTL.IAM.ESCALATE.CREATEACCESSKEY.001  iam:CreateAccessKey via " + arn + "policy/rotate-keys\n" +
		"  HIGH      " + arn + "user/bob  CTL.IAM.ESCALATE.PASSROLE.RUNINSTANCES.001  " +
		"ec2:RunInstances via " + arn + "policy/start-servers,iam:PassRole via " + arn + "policy/start-servers\n" +
		"  LOW       zed  CTL.X  NO EVIDENCE\n\n  How to fix\n"
	if !strings.HasPrefix(got, want) {
		t.Errorf("details:\n%s\nwant:\n%s", got, want)
	}
	if !strings.Contains(contract, `"obs.v0.1"`) || !strings.Contains(contract, `"collected_by":"arn:aws:iam::111122223333:user/admin"`) {
		t.Errorf("contract JSON not stored: %.100s", contract)
	}
	if !strings.HasPrefix(advice, "Scope `iam:CreateAccessKey` to") {
		t.Errorf("advice = %q", advice)
	}
}

func TestHowToFix(t *testing.T) {
	db, _, err := evaluateSample(t, "")
	if err != nil {
		t.Fatal(err)
	}
	alice, bob, _ := strings.Cut(howToFix(t, db), "\n  2. ")
	if !strings.Contains(alice, "\n  How to fix\n  1. User alice ") || !strings.Contains(alice, "removes iam:CreateAccessKey from policy rotate-keys") {
		t.Errorf("alice's fix: %s", alice)
	}
	if !strings.Contains(bob, "removes iam:PassRole") || !strings.Contains(bob, `"Action":["ec2:RunInstances"]`) {
		t.Errorf("bob's fix: %s", bob)
	}
	if !strings.Contains(bob, "\n     Affects:     no one else\n     Check first: ") {
		t.Errorf("bob's layout: %s", bob)
	}
}

// bob and carol share the policy, so one command closes both findings.
func TestSameCommandsAreOneFix(t *testing.T) {
	db, _, err := evaluateSample(t, `INSERT INTO iam_user (arn, name, "groups", attached_policy_arns, account_id)
		SELECT replace(arn, 'bob', 'carol'), 'carol', "groups", attached_policy_arns, account_id FROM iam_user WHERE name = 'bob'`)
	if err != nil {
		t.Fatal(err)
	}
	got := howToFix(t, db)
	const user, control = "arn:aws:iam::111122223333:user/", "  CTL.IAM.ESCALATE.PASSROLE.RUNINSTANCES.001\n"
	if !strings.Contains(got, "     Closes:      "+user+"bob"+control+"                  "+user+"carol"+control+"     Run:         aws ") {
		t.Errorf("not closed by one fix:\n%s", got)
	}
	if !strings.Contains(got, "     Affects:     "+user+"carol\n") {
		t.Errorf("carol, who loses access too, is not in Affects:\n%s", got)
	}
	// On the screen they are one problem that names both.
	if got := screen(t, db); strings.Count(got, "PROBLEM") != 2 || !strings.Contains(got, "\n\n  User    bob\n  User    carol\n  Why     ") ||
		strings.Count(got, "     aws ") != 2 {
		t.Errorf("not one problem for bob and carol:\n%s", got)
	}
	if strings.Contains(got, "  3. ") {
		t.Errorf("more than two fixes:\n%s", got)
	}
}

const alicesFix = `aws iam create-policy-version --policy-arn arn:aws:iam::111122223333:policy/rotate-keys --policy-document '{"Statement":[{"Action":["iam:ListAccessKeys"],"Effect":"Allow","Resource":"*","Sid":"RotateKeys"}],"Version":"2012-10-17"}' --set-as-default`

const wantScreen = `PROBLEM  This user can take over another user

  User    alice
  Why     It can create an access key for another user and act as them.

FIX IT

  1. Open the lab shell:
     make shell

  2. Paste this, then type exit:
     ` + alicesFix + `

  3. Check that it worked:
     make verify
`

func TestScreen(t *testing.T) {
	db, _, err := evaluateSample(t, `UPDATE iam_user SET attached_policy_arns = '[]' WHERE name = 'bob'`)
	if err != nil {
		t.Fatal(err)
	}
	if got := screen(t, db); got != wantScreen {
		t.Errorf("want:\n%s", wantScreen)
	}
	// Two problems are numbered, with one FIX IT for both.
	if db, _, err = evaluateSample(t, ""); err != nil {
		t.Fatal(err)
	}
	got := screen(t, db)
	if !strings.HasPrefix(got, "PROBLEM 1  This user can take over") || !strings.Contains(got, "\n\nPROBLEM 2  ") ||
		strings.Count(got, "FIX IT") != 1 || strings.Count(got, "     aws ") != 2 {
		t.Errorf("two problems:\n%s", got)
	}
}

// removed takes away what one finding of alice or bob needs, as its fix would.
func removed(user string) string {
	return `UPDATE iam_user SET attached_policy_arns = '[]' WHERE name = '` + user + `';`
}

func TestCompare(t *testing.T) {
	const alice, bob = "This user can take over another user", "This user can start a server with a stronger role"
	for _, c := range []struct{ name, before, after, want string }{
		{"fixed", "", removed("alice") + removed("bob"),
			"FIXED  Every problem is gone\n\n  Gone        " + alice + " (alice)\n  Gone        " + bob + " (bob)\n"},
		{"one user", removed("bob"), removed("alice") + removed("bob"),
			"FIXED  Every problem is gone\n\n  Gone        " + alice + "\n"},
		{"deleted", removed("bob"), removed("bob") + `DELETE FROM iam_user WHERE name = 'alice'`,
			"FIXED  Every problem is gone\n\n  Gone        " + alice + " (alice, deleted)\n"},
		{"not fixed", "", "",
			"NOT FIXED\n\n  Still open  " + alice + " (alice)\n  Still open  " + bob + " (bob)\n"},
		{"one of two fixed", "", removed("alice"),
			"NOT FIXED\n\n  Gone        " + alice + " (alice)\n  Still open  " + bob + " (bob)\n"},
		{"fixed, but a new one appeared", removed("bob"), removed("alice"),
			"NOT FIXED\n\n  Gone        " + alice + " (alice)\n  New         " + bob + " (bob)\n"},
		{"no safe command", removed("bob"), removed("bob"), "NOT FIXED\n\n  Still open  "},
	} {
		t.Run(c.name, func(t *testing.T) {
			before, _, err := evaluateSample(t, c.before)
			if err != nil {
				t.Fatal(err)
			}
			after, _, err := evaluateSample(t, c.after)
			if err != nil {
				t.Fatal(err)
			}
			if c.name == "no safe command" {
				noSafeFix(t, before)
				noSafeFix(t, after)
			}
			var b bytes.Buffer
			fixed, err := Compare(t.Context(), &b, file(t, before), file(t, after))
			if err != nil {
				t.Fatal(err)
			}
			readable(t, b.String())
			if fixed == strings.HasPrefix(b.String(), "NOT FIXED") {
				t.Errorf("fixed is %v, but the screen says otherwise", fixed)
			}
			// Only what has a safe command and is still open gets a FIX IT.
			got, steps, fix := strings.Cut(b.String(), "\nFIX IT\n")
			if c.name == "no safe command" {
				if fix || !strings.HasPrefix(got, c.want) || !strings.Contains(got, "by hand") {
					t.Errorf("want the reason and no FIX IT")
				}
			} else if got != c.want || fix == fixed || fix && strings.Count(steps, "     aws ") != strings.Count(got, "Still open")+strings.Count(got, "New ") {
				t.Errorf("want:\n%s", c.want)
			}
			if got := howToFix(t, after); !strings.Contains(got, "\nWhat changed\n  ") {
				t.Errorf("details has no change:\n%s", got)
			}
		})
	}
}

// The user of lab/scenarios/own-deny.tf: a Deny that they can delete closes nothing.
// The Deny of the fix does, because it also stops them from deleting it.
func TestOwnDeny(t *testing.T) {
	const deny = `{"PolicyName":"no-keys","PolicyDocument":{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":"iam:CreateAccessKey","Resource":"*"}]}}`
	policies := func(more string) string {
		return removed("bob") + `UPDATE iam_user SET attached_policy_arns = '[]', inline_policies = '[{"PolicyName":"allow","PolicyDocument":{"Version":"2012-10-17","Statement":[
			{"Effect":"Allow","Action":"iam:CreateAccess*","Resource":"*"},
			{"Effect":"Allow","Action":"iam:DeleteUserPolicy","Resource":"arn:aws:iam::111122223333:user/alice"}]}},` + deny + more + `]' WHERE name = 'alice'`
	}
	db, findings, err := evaluateSample(t, policies(""))
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 || findings[0].ControlID != "CTL.IAM.ESCALATE.CREATEACCESSKEY.001" {
		t.Fatalf("want one finding, for the access key: %v", findings)
	}
	_, command, _ := strings.Cut(screen(t, db), "     aws iam put-user-policy --user-name alice --policy-name ")
	name, document, _ := strings.Cut(command, " --policy-document '")
	document, _, ok := strings.Cut(document, "'\n")
	if !ok || name == "no-keys" || !strings.Contains(document, "iam:DeleteUserPolicy") {
		t.Fatalf("want one new policy that also denies deleting it: %s", command)
	}
	if _, findings, err = evaluateSample(t, policies(`,{"PolicyName":"`+name+`","PolicyDocument":`+document+`}`)); err != nil || len(findings) != 0 {
		t.Errorf("after the fix: %v, error %v", findings, err)
	}
}

// The users of lab/scenarios/new-role.tf and new-group.tf: a role or group that they
// can create counts, although none with such a name exists. Creating it alone doesn't.
func TestNewTargets(t *testing.T) {
	for _, c := range []struct{ name, actions, resource, want string }{
		{"role", `"iam:CreateRole","iam:AttachRolePolicy"`, "role/new-*", "ATTACHROLEPOLICY.001 ATTACHROLEPOLICY.NOCONDITION.001"},
		{"group", `"iam:CreateGroup","iam:AttachGroupPolicy","iam:AddUserToGroup"`, "group/new-*", "ADDUSERTOGROUP.001"},
		{"only create", `"iam:CreateRole","iam:CreateGroup"`, "*", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			resource := c.resource
			if resource != "*" {
				resource = "arn:aws:iam::111122223333:" + resource
			}
			_, findings, err := evaluateSample(t, removed("bob")+`UPDATE iam_user SET attached_policy_arns = '[]', inline_policies = '[{"PolicyName":"create","PolicyDocument":{"Version":"2012-10-17","Statement":[
				{"Effect":"Allow","Action":[`+c.actions+`],"Resource":"`+resource+`"}]}}]' WHERE name = 'alice'`)
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, f := range findings {
				got = append(got, strings.TrimPrefix(string(f.ControlID), "CTL.IAM.ESCALATE."))
			}
			slices.Sort(got)
			if strings.Join(got, " ") != c.want {
				t.Errorf("got %v, want %s", got, c.want)
			}
		})
	}
}

// Two fixes that write the same policy would undo each other: only the first
// is printed, and the next snapshot gives the second. Fixes that write
// different policies are printed together.
func TestFixesThatClash(t *testing.T) {
	doc := func(actions string) string {
		return `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["iam:ListUsers",` + actions + `],"Resource":"*"}]}`
	}
	const key, password = `"iam:CreateAccessKey"`, `"iam:CreateLoginProfile"`
	managed := func(name, actions string) string {
		return `UPDATE iam_policy SET policy = '` + doc(actions) + `' WHERE name = '` + name + `';
			UPDATE iam_policy_version SET document = (SELECT policy FROM iam_policy WHERE arn = policy_arn);`
	}
	inline := func(policies ...string) string {
		return `UPDATE iam_user SET attached_policy_arns = '[]', inline_policies = '[` + strings.Join(policies, ",") + `]' WHERE name = 'alice';`
	}
	policy := func(name, actions string) string {
		return `{"PolicyName":"` + name + `","PolicyDocument":` + doc(actions) + `}`
	}
	alone := removed("bob")
	const held = "\nFIX IT\n\n  Problem 2 needs its own fix. make verify shows it next.\n\n  1. "
	for _, c := range []struct {
		name, edit, next string // next: the account after the first fix; "" if both are printed
	}{
		{"one managed policy", alone + managed("rotate-keys", key+","+password), alone + managed("rotate-keys", password)},
		{"two managed policies", managed("rotate-keys", key) + managed("start-servers", password), ""},
		{"one inline policy", alone + inline(policy("a", key+","+password)), alone + inline(policy("a", password))},
		{"two inline policies", alone + inline(policy("a", key), policy("b", password)), ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			before, _, err := evaluateSample(t, c.edit)
			if err != nil {
				t.Fatal(err)
			}
			got, commands := screen(t, before), 2
			if c.next != "" {
				commands = 1
			}
			if strings.Count(got, "PROBLEM ") != 2 || strings.Count(got, "     aws ") != commands || strings.Contains(got, held) != (c.next != "") {
				t.Fatalf("want 2 problems and %d commands", commands)
			}
			if c.next == "" {
				return
			}
			// Nothing done: make verify holds the same one back, and numbers the problems.
			for _, v := range []struct {
				edit string
				held bool
			}{{c.edit, true}, {c.next, false}} {
				after, _, err := evaluateSample(t, v.edit)
				if err != nil {
					t.Fatal(err)
				}
				var b bytes.Buffer
				if _, err := Compare(t.Context(), &b, file(t, before), file(t, after)); err != nil {
					t.Fatal(err)
				}
				readable(t, b.String())
				if strings.Count(b.String(), "     aws ") != 1 || strings.Contains(b.String(), held) != v.held || strings.Contains(b.String(), "  Still open  Problem 2: ") != v.held {
					t.Errorf("held back should be %v", v.held)
				}
			}
		})
	}
}

// noSafeFix makes alice's finding one of a control that the remediation library
// has no fix for, and saves the library's answer.
func noSafeFix(t *testing.T, db *sql.DB) {
	t.Helper()
	f := stave.Finding{AssetID: "arn:aws:iam::111122223333:user/alice", ControlID: "CTL.IAM.ESCALATE.OTHER.001"}
	if _, err := db.Exec(`DELETE FROM fixes WHERE principal LIKE '%alice'; UPDATE findings SET control = ? WHERE principal LIKE '%alice'`, string(f.ControlID)); err != nil {
		t.Fatal(err)
	}
	fixes, err := remediation.Remediate(t.Context(), db, []stave.Finding{f})
	if err != nil {
		t.Fatal(err)
	}
	if err := utils.SaveFixes(t.Context(), db, fixes); err != nil {
		t.Fatal(err)
	}
}

// A finding with no safe command is printed with the reason, and the other
// finding still gets its fix.
func TestNoSafeCommand(t *testing.T) {
	db, findings, err := evaluateSample(t, "")
	if err != nil {
		t.Fatal(err)
	}
	noSafeFix(t, db)
	got := howToFix(t, db)
	if !strings.Contains(got, "\n  No safe command: arn:aws:iam::111122223333:user/alice  CTL.IAM.ESCALATE.OTHER.001: ") || !strings.Contains(got, "\n  2. User bob ") {
		t.Errorf("%s", got)
	}

	if got := screen(t, db); !strings.Contains(got, "  No fix  Fix this one by hand: ") || strings.Count(got, "     aws ") != 1 {
		t.Errorf("the screen does not say why:\n%s", got)
	}
	// With no command at all there is no FIX IT.
	if _, err := db.Exec(`DELETE FROM findings WHERE principal LIKE '%bob'`); err != nil {
		t.Fatal(err)
	}
	if got := screen(t, db); strings.Contains(got, "FIX IT") || strings.Contains(got, "make ") || !strings.Contains(got, "  No fix  ") {
		t.Errorf("want the reason instead of FIX IT:\n%s", got)
	}

	// Any other error stops the run.
	db.Close()
	if _, err := remediation.Remediate(t.Context(), db, findings); err == nil {
		t.Error("a closed database gave no error")
	}
}

// A Deny that doesn't fit beside a user's inline policies has the longest reason
// there is. Both pages show all of it, on two lines, and no FIX IT.
func TestNoRoomForDeny(t *testing.T) {
	edit := removed("bob") + `UPDATE iam_policy SET policy = replace(policy, 'iam:CreateAccessKey', 'iam:CreateAccess*');
		UPDATE iam_policy_version SET document = (SELECT policy FROM iam_policy WHERE arn = policy_arn);
		UPDATE iam_user SET inline_policies = '[{"PolicyName":"big","PolicyDocument":{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::` + strings.Repeat("x", 1800) + `"}]}}]' WHERE name = 'alice'`
	before, _, err := evaluateSample(t, edit)
	if err != nil {
		t.Fatal(err)
	}
	after, _, err := evaluateSample(t, edit)
	if err != nil {
		t.Fatal(err)
	}
	const want = `PROBLEM  Principal Must Not Escalate via iam:CreateAccessKey On Another User

  User    alice
  No fix  Fix this one by hand: the Deny doesn't fit in this user's inline
          policies
`
	if got := screen(t, before); got != want {
		t.Errorf("make demo: want:\n%s", want)
	}
	const wantAfter = `NOT FIXED

  Still open  Principal Must Not Escalate via iam:CreateAccessKey On Another
              User: Fix this one by hand: the Deny doesn't fit in this user's
              inline policies
`
	var b bytes.Buffer
	if _, err := Compare(t.Context(), &b, file(t, before), file(t, after)); err != nil {
		t.Fatal(err)
	}
	readable(t, b.String())
	if b.String() != wantAfter {
		t.Errorf("make verify: want:\n%s", wantAfter)
	}
}

// Each Deny for one user fits alone, but not all together: FIX IT says which
// commands AWS may refuse, before the person pastes them.
func TestCommandsThatMayBeRefused(t *testing.T) {
	edit := removed("bob") + `UPDATE iam_policy SET policy = replace(policy, 'iam:CreateAccessKey', 'iam:*') WHERE name = 'rotate-keys';
		UPDATE iam_policy_version SET document = (SELECT policy FROM iam_policy WHERE arn = policy_arn)`
	before, _, err := evaluateSample(t, edit)
	if err != nil {
		t.Fatal(err)
	}
	after, _, err := evaluateSample(t, edit)
	if err != nil {
		t.Fatal(err)
	}
	const want = `
FIX IT

  Problems 10, 11, 12, 13, 14: Check whether you have run the earlier fixes for
  this user. Go if you haven't. If you have, AWS may refuse this command:
  removing or narrowing the policy that allows the action is better.

  1. Open the lab shell:
`
	if got := screen(t, before); !strings.Contains(got, want) {
		t.Errorf("make demo: want%s", want)
	}
	var b bytes.Buffer
	if _, err := Compare(t.Context(), &b, file(t, before), file(t, after)); err != nil {
		t.Fatal(err)
	}
	readable(t, b.String())
	if !strings.Contains(b.String(), want) || !strings.Contains(b.String(), "\n  Still open  Problem 14: ") {
		t.Errorf("make verify: want the numbers and%s", want)
	}
}

// A single quote reaches the output exactly as the library quoted it.
func TestQuoteInCommand(t *testing.T) {
	db, findings, err := evaluateSample(t, `UPDATE iam_policy SET policy = json_insert(policy, '$.Statement[#]', json('{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::files/o''brien"}')) WHERE name = 'start-servers';
		UPDATE iam_policy_version SET document = (SELECT policy FROM iam_policy WHERE arn = policy_arn)`)
	if err != nil {
		t.Fatal(err)
	}
	fixes, err := remediation.Remediate(t.Context(), db, findings)
	if err != nil {
		t.Fatal(err)
	}
	got, quoted := howToFix(t, db), 0
	for _, f := range fixes {
		for _, c := range f.Commands {
			if strings.Contains(c, `o'\''brien`) {
				quoted++
			}
			if !strings.Contains(got, " "+c+"\n") {
				t.Errorf("not printed as given: %s", c)
			}
		}
	}
	if quoted == 0 {
		t.Error("no command has a quote")
	}
}

// wantNoFixes checks that nothing was saved in fixes and nothing is printed.
func wantNoFixes(t *testing.T, db *sql.DB) {
	t.Helper()
	var saved, printed int
	if err := db.QueryRow(`SELECT (SELECT count(*) FROM fixes), (SELECT count(*) FROM details)`).Scan(&saved, &printed); err != nil {
		t.Fatal(err)
	}
	if saved != 0 || printed != 0 {
		t.Errorf("%d fixes and %d printed lines, want none", saved, printed)
	}
}

func TestSaveNoFixes(t *testing.T) {
	for name, fixes := range map[string][]remediation.Fix{"nil": nil, "empty": {}} {
		t.Run(name, func(t *testing.T) {
			db, err := utils.CreateDatabase(t.Context(), "sqlite3", filepath.Join(t.TempDir(), "none.db"), schema)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			if err := utils.SaveFixes(t.Context(), db, fixes); err != nil {
				t.Fatal(err)
			}
			wantNoFixes(t, db)
		})
	}
}

// An account with no escalation path is a result, not an error.
func TestNoEscalationPath(t *testing.T) {
	db, findings, err := evaluateSample(t, `UPDATE iam_user SET attached_policy_arns = '[]' WHERE name IN ('alice', 'bob')`)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 0 {
		t.Errorf("%d findings, want 0", len(findings))
	}
	wantNoFixes(t, db)
}

// Broken data is an error that names the fault, never "0 paths".
func TestBrokenSnapshotIsAnError(t *testing.T) {
	for want, edit := range map[string]string{
		"iam_policy_version":               `DROP TABLE iam_policy_version`,
		"rotate-keys":                      `DELETE FROM iam_policy WHERE name = 'rotate-keys'`,
		"attached_policy_arns":             `UPDATE iam_user SET attached_policy_arns = '{}'`,
		"/_snapshot_meta/0/schema_version": `UPDATE _snapshot_meta SET schema_version = 99`,
	} {
		if _, findings, err := evaluateSample(t, edit); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %d findings, error %v", edit, len(findings), err)
		}
	}
}

// An assessment that isn't complete never leaves apply.
func TestUndecidedGivesNoAssessment(t *testing.T) {
	obs := `{"schema_version":"obs.v0.1","captured_at":"2026-01-01T00:00:00Z","generated_by":{"source_type":"aws-iam-snapshot","tool":"t","collected_by":"x"},
		"assets":[{"id":"arn:aws:iam::111122223333:user/alice","type":"aws_iam_user","vendor":"aws","properties":{"identity":{"kind":"user"}}}]}`
	if got, err := apply(t.Context(), []byte(obs), "CTL.IAM.ESCALATE."); err == nil || got != nil || !strings.Contains(err.Error(), "inconclusive") {
		t.Errorf("assessment %v, error %v", got, err)
	}
}

// A fault stops the run at the step that finds it, and the error starts with
// that step's name, once. An empty account must not read as one with no problem.
func TestErrorNamesItsStep(t *testing.T) {
	for edit, want := range map[string][2]string{
		`DELETE FROM iam_user; DELETE FROM iam_role`:                         {"validate collected: ", "no users or roles were collected"},
		`UPDATE iam_user SET account_id = '444455556666' WHERE name = 'bob'`: {"validate collected: ", "1 users or roles are not in account"},
		`UPDATE iam_user SET arn = 'not-an-arn' WHERE name = 'alice'`:        {"validate collected: ", "not-an-arn"},
		`DELETE FROM iam_policy WHERE name = 'rotate-keys'`:                  {"transform: ", "rotate-keys"},
		`DROP TABLE findings`: {"apply: ", "findings"},
		`DROP TABLE fixes`:    {"remediate: ", "fixes"},
	} {
		_, findings, err := evaluateSample(t, edit)
		if err == nil || findings != nil || !strings.HasPrefix(err.Error(), want[0]) || strings.Count(err.Error(), want[0]) != 1 || !strings.Contains(err.Error(), want[1]) {
			t.Errorf("%s: %d findings, error %v", edit, len(findings), err)
		}
	}
}

// A failed run leaves no file, not even one from a run that was killed.
func TestFailedRunLeavesNoFile(t *testing.T) {
	dir := t.TempDir()
	path, ext := filepath.Join(dir, "account.db"), filepath.Join(dir, "ext") // ext is not a real extension
	for _, f := range []string{ext, path + ".partial"} {
		if err := os.WriteFile(f, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	conn := utils.Connection{Endpoint: "https://127.0.0.1:1", Account: "111122223333", Region: "r", Retries: 1}
	_, err := Run(t.Context(), utils.Settings{Steampipe: utils.Steampipe{Extension: ext}}, conn, path)
	if err == nil || !strings.HasPrefix(err.Error(), "collect: ") {
		t.Errorf("without Steampipe: %v", err)
	}
	if left, _ := filepath.Glob(path + "*"); len(left) > 0 {
		t.Errorf("left behind: %v", left)
	}
}

// CapturedIAM types a policy document only as an object, so a bad Effect
// passes the schema; transform's own input check stops it, as an input
// ContractError naming the value.
func TestBadEffectStopsTransform(t *testing.T) {
	_, _, err := evaluateSample(t, `UPDATE iam_policy_version SET document = replace(document, '"Allow"', '"Maybe"') WHERE policy_arn LIKE '%rotate-keys'`)
	var ce *contract.ContractError
	if !errors.As(err, &ce) || ce.Side != "input" || ce.Contract != "CapturedIAM" || !strings.Contains(err.Error(), `"Maybe"`) {
		t.Errorf("Effect Maybe: %v", err)
	}
	t.Logf("Effect Maybe: %v", err)
}

// An answer that breaks IamSnapshot stops the run before apply.
func TestTransformedBreaksContract(t *testing.T) {
	db, _, err := evaluateSample(t, "")
	if err != nil {
		t.Fatal(err)
	}
	_, obs, err := transform(t.Context(), db, collector)
	if err != nil {
		t.Fatal(err)
	}
	for name, edit := range map[string]func(doc map[string]any){
		"one asset removed":   func(doc map[string]any) { doc["assets"] = doc["assets"].([]any)[1:] },
		"unknown extra field": func(doc map[string]any) { doc["assets"].([]any)[0].(map[string]any)["surprise"] = true },
	} {
		var doc map[string]any
		if err := json.Unmarshal(obs, &doc); err != nil {
			t.Fatal(err)
		}
		edit(doc)
		broken, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		if err := utils.ValidateTransformed(t.Context(), db, broken); err == nil {
			t.Errorf("%s: %v", name, err)
		} else {
			t.Logf("%s: %v", name, err)
		}
	}
}

// schema.sql's default schema_version must be the layout transform reads.
func TestSchemaVersion(t *testing.T) {
	db, err := utils.CreateDatabase(t.Context(), "sqlite3", filepath.Join(t.TempDir(), "v.db"), schema)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var got string
	if err := db.QueryRow(`SELECT dflt_value FROM pragma_table_info('_snapshot_meta') WHERE name = 'schema_version'`).Scan(&got); err != nil {
		t.Fatal(err)
	}
	if want := strconv.Itoa(iam.SchemaVersion); got != want {
		t.Errorf("schema.sql writes schema_version %s, transform reads %s", got, want)
	}
}

// Stave's full report names ARNs: a run must not leave it, or anything else, in
// the user's cache folder.
func TestNothingInCacheFolder(t *testing.T) {
	home := t.TempDir()
	// Set, it would hide a Stave that saves its report.
	t.Setenv("STAVE_DISABLE_ASSESSMENT_CACHE", "")
	for _, name := range []string{"HOME", "XDG_CACHE_HOME", "LocalAppData"} { // os.UserCacheDir reads one of these
		t.Setenv(name, home)
	}
	if _, _, err := evaluateSample(t, ""); err != nil {
		t.Fatal(err)
	}
	if left, err := os.ReadDir(home); err != nil || len(left) > 0 {
		t.Errorf("left behind: %v, error %v", left, err)
	}
}
