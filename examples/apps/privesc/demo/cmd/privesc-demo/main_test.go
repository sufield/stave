package main

import (
	"bytes"
	"context"
	"database/sql"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fixture is privesc4's snapshot, captured alone on a clean emulator (labs.sh).
const fixture = "../../testdata/labs/privesc4.db"

func runMain(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := Main(context.Background(), args, &out, &errb)
	return code, out.String(), errb.String()
}

// The saved snapshot needs no emulator: privesc4 fires and names its policy
// and statement.
func TestEvaluateSavedSnapshot(t *testing.T) {
	code, out, stderr := runMain(t, "evaluate", fixture)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	want := "arn:aws:iam::000000000000:user/privesc4-CreateAccessKey-user CTL.IAM.ESCALATE.CREATEACCESSKEY.001\n" +
		"    iam:CreateAccessKey via arn:aws:iam::000000000000:policy/privesc4-CreateAccessKey statement #0"
	if !strings.Contains(out, want) {
		t.Fatalf("privesc4 finding with evidence missing:\n%s", out)
	}
}

func TestEvaluateRefusesForeignAccount(t *testing.T) {
	p := filepath.Join(t.TempDir(), "s.db")
	copyFile(t, fixture, p)
	db, err := sql.Open("sqlite3", p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE _snapshot_meta SET account_id = '123456789012'`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	if code, _, stderr := runMain(t, "evaluate", p); code != 2 || !strings.Contains(stderr, "refused") {
		t.Fatalf("exit %d, %s; want 2 refused", code, stderr)
	}
}

// A missing or non-loopback endpoint stops before any call: exit 2, no file.
func TestNonEmulatorEndpointRefused(t *testing.T) {
	for _, ep := range []string{"", "https://iam.amazonaws.com", "http://127.0.0.1:9297"} {
		t.Setenv("AWS_ENDPOINT_URL", ep)
		p := filepath.Join(t.TempDir(), "s.db")
		for _, cmd := range []string{"run", "capture"} {
			if code, _, stderr := runMain(t, cmd, p); code != 2 || !strings.Contains(stderr, "refused") {
				t.Errorf("%s with %q: exit %d, %s", cmd, ep, code, stderr)
			}
			assertNoDB(t, p)
		}
	}
}

// A call the emulator refuses (wrong secret) exits 2 and leaves no database.
func TestRefusedCallLeavesNoDB(t *testing.T) {
	needEmulator(t)
	creds := filepath.Join(t.TempDir(), "creds")
	id := strings.Fields(strings.SplitN(readFile(t, os.Getenv("AWS_SHARED_CREDENTIALS_FILE")), "aws_access_key_id", 2)[1])[1]
	os.WriteFile(creds, []byte("[default]\naws_access_key_id = "+id+"\naws_secret_access_key = wrong\n"), 0o600)
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", creds)
	t.Setenv("AWS_ENDPOINT_URL", "https://127.0.0.1:9297")
	p := filepath.Join(t.TempDir(), "s.db")
	if code, _, stderr := runMain(t, "run", p); code != 2 || !strings.Contains(stderr, "capture failed") {
		t.Fatalf("exit %d, %s; want 2 capture failed", code, stderr)
	}
	assertNoDB(t, p)
}

// run works on whatever the emulator holds (labs.sh clears it between labs,
// so lab data is checked there, per lab): exit 0, a report, only the .db.
func TestRunAgainstEmulator(t *testing.T) {
	needEmulator(t)
	t.Setenv("AWS_ENDPOINT_URL", "https://127.0.0.1:9297")
	p := filepath.Join(t.TempDir(), "s.db")
	code, out, stderr := runMain(t, "run", p)
	if code != 0 || !strings.Contains(out, " findings\n") {
		t.Fatalf("exit %d, %s\n%s", code, stderr, out)
	}
	entries, _ := os.ReadDir(filepath.Dir(p))
	if len(entries) != 1 {
		t.Errorf("run left %d files, want only the .db", len(entries))
	}
}

func needEmulator(t *testing.T) {
	if os.Getenv("PRIVESC_EXTENSION") == "" {
		t.Skip("needs the emulator and the Steampipe extension: run through demo/dev.sh in the stave-labs copy of this app (workshop/emulator/apps/privesc)")
	}
}

func assertNoDB(t *testing.T, p string) {
	t.Helper()
	for _, f := range []string{p, p + ".partial"} {
		if _, err := os.Stat(f); err == nil {
			t.Errorf("%s exists", f)
		}
	}
}

func readFile(t *testing.T, p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func copyFile(t *testing.T, from, to string) {
	in, err := os.Open(from)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	out, err := os.Create(to)
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	if _, err := io.Copy(out, in); err != nil {
		t.Fatal(err)
	}
}

// The app's own controls load and fire: a role that can attach a policy to
// another user and create that user's access key (built from privesc4's
// snapshot, where privesc4-CreateAccessKey-user is the victim).
func TestLocalControlsFire(t *testing.T) {
	db := filepath.Join(t.TempDir(), "s.db")
	b, err := os.ReadFile(fixture)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(db, b, 0o600); err != nil {
		t.Fatal(err)
	}
	w, err := sql.Open("sqlite3", db)
	if err != nil {
		t.Fatal(err)
	}
	doc := `{"Statement":[{"Effect":"Allow","Action":["iam:AttachUserPolicy","iam:PutUserPolicy","iam:CreateAccessKey"],"Resource":"arn:aws:iam::000000000000:user/privesc4-*"}]}`
	for _, q := range []string{
		`INSERT INTO iam_role (arn, name, assume_role_policy, inline_policies, attached_policy_arns) VALUES ('arn:aws:iam::000000000000:role/lateral', 'lateral', '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}]}', json_array(json_object('PolicyName','p','PolicyDocument',json('` + doc + `'))), '[]')`,
	} {
		if _, err := w.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	w.Close()
	code, out, stderr := runMain(t, "evaluate", db)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	for _, c := range []string{"CTL.IAM.ESCALATE.ATTACHUSERPOLICY.ACCESSKEY.001", "CTL.IAM.ESCALATE.PUTUSERPOLICY.ACCESSKEY.001"} {
		if !strings.Contains(out, "role/lateral "+c+"\n") {
			t.Errorf("%s did not fire on the role:\n%s", c, out)
		}
	}
}

// A user who can only manage their own access keys, login profile or password
// is not escalating; a role that can do it to that user is.
func TestOwnCredentialsAreNotEscalation(t *testing.T) {
	for lab, action := range map[string]string{
		"privesc4": "iam:CreateAccessKey",
		"privesc5": "iam:CreateLoginProfile",
		"privesc6": "iam:UpdateLoginProfile",
	} {
		for name, resource := range map[string]string{
			"variable": "arn:aws:iam::000000000000:user/${aws:username}",
			"own ARN":  "", // filled in below
		} {
			t.Run(lab+" "+name, func(t *testing.T) {
				db := filepath.Join(t.TempDir(), "s.db")
				copyFile(t, filepath.Join("..", "..", "testdata", "labs", lab+".db"), db)
				w, err := sql.Open("sqlite3", db)
				if err != nil {
					t.Fatal(err)
				}
				var user, policy string
				if err := w.QueryRow(`SELECT arn, json_extract(attached_policy_arns, '$[0]') FROM iam_user WHERE name LIKE ? || '-%'`, lab).Scan(&user, &policy); err != nil {
					t.Fatal(err)
				}
				want := 0
				if resource == "" {
					resource, want = user, 1 // the lab's role reaches the user
				}
				// Something that the role doesn't have, or it gains nothing from the user.
				if _, err := w.Exec(`UPDATE iam_user SET inline_policies = '[{"PolicyName":"more","PolicyDocument":{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}}]' WHERE arn = ?`, user); err != nil {
					t.Fatal(err)
				}
				doc := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"` + action + `","Resource":"` + resource + `"}]}`
				if _, err := w.Exec(`UPDATE iam_policy SET policy = ? WHERE arn = ?`, doc, policy); err != nil {
					t.Fatal(err)
				}
				if _, err := w.Exec(`UPDATE iam_policy_version SET document = ? WHERE policy_arn = ? AND is_default`, doc, policy); err != nil {
					t.Fatal(err)
				}
				w.Close()
				code, out, stderr := runMain(t, "evaluate", db)
				if code != 0 {
					t.Fatalf("exit %d: %s", code, stderr)
				}
				if strings.Contains(out, user+" CTL.") {
					t.Errorf("%s is reported for their own credentials:\n%s", user, out)
				}
				if got := strings.Count(out, " CTL.IAM.ESCALATE."); got != want {
					t.Errorf("%d findings, want %d:\n%s", got, want, out)
				}
			})
		}
	}
}
