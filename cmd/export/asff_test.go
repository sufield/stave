package export

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sufield/stave/internal/cli/ui"
)

func writeAssessment(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "findings.json")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func runASFFCmd(t *testing.T, args ...string) (string, error) {
	t.Helper()
	cmd := newASFFCmd()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&bytes.Buffer{})
	cmd.SetArgs(args)
	err := cmd.Execute()
	return out.String(), err
}

const s3Assessment = `{"run":{"eval_time":"2026-01-15T12:00:00Z"},"findings":[
	{"control_id":"CTL.TEST.001","asset_id":"arn:aws:s3:::lab-bucket"}]}`

func TestASFFCmd_FlagsSetProductARN(t *testing.T) {
	t.Setenv("AWS_ACCOUNT_ID", "999988887777")
	t.Setenv("AWS_REGION", "eu-west-1")
	p := writeAssessment(t, s3Assessment)
	out, err := runASFFCmd(t, "--assessment", p, "--account-id", "111122223333", "--region", "us-east-1")
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	want := "arn:aws:securityhub:us-east-1:111122223333:product/111122223333/default"
	if !strings.Contains(out, want) {
		t.Errorf("output lacks %s (flags must win over env):\n%s", want, out)
	}
	if !strings.HasSuffix(out, "\n") {
		t.Error("output should end with a newline")
	}
}

func TestASFFCmd_EnvFallback(t *testing.T) {
	t.Setenv("AWS_ACCOUNT_ID", "999988887777")
	t.Setenv("AWS_REGION", "eu-west-1")
	p := writeAssessment(t, s3Assessment)
	out, err := runASFFCmd(t, "--assessment", p)
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	if !strings.Contains(out, "arn:aws:securityhub:eu-west-1:999988887777:") {
		t.Errorf("env identity not used:\n%s", out)
	}
}

func TestASFFCmd_MissingIdentityIsUserErrorWithHint(t *testing.T) {
	t.Setenv("AWS_ACCOUNT_ID", "")
	t.Setenv("AWS_REGION", "")
	p := writeAssessment(t, s3Assessment)
	_, err := runASFFCmd(t, "--assessment", p)
	var ue *ui.UserError
	if !errors.As(err, &ue) {
		t.Fatalf("err = %v, want ui.UserError (exit 2)", err)
	}
	for _, s := range []string{"--account-id", "--region", "AWS_ACCOUNT_ID", "AWS_REGION"} {
		if !strings.Contains(err.Error(), s) {
			t.Errorf("err = %q, hint should mention %s", err, s)
		}
	}
}

func TestASFFCmd_MalformedAccountFailsBeforeReading(t *testing.T) {
	t.Setenv("AWS_ACCOUNT_ID", "")
	t.Setenv("AWS_REGION", "")
	// Assessment path does not exist: PreRunE must reject the flag first.
	_, err := runASFFCmd(t, "--assessment", "/nonexistent.json", "--account-id", "12345")
	var ue *ui.UserError
	if !errors.As(err, &ue) || !strings.Contains(err.Error(), "invalid AWS account ID") {
		t.Fatalf("err = %v, want invalid-account UserError", err)
	}
}

func TestASFFCmd_ParseErrorHasNoIdentityHint(t *testing.T) {
	p := writeAssessment(t, "not json")
	_, err := runASFFCmd(t, "--assessment", p, "--account-id", "111122223333", "--region", "us-east-1")
	var ue *ui.UserError
	if !errors.As(err, &ue) {
		t.Fatalf("err = %v, want ui.UserError", err)
	}
	if strings.Contains(err.Error(), "--account-id") {
		t.Errorf("parse error should not carry the identity hint: %q", err)
	}
}
