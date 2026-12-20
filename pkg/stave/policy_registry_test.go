package stave

import (
	"encoding/json"
	"os"
	"os/exec"
	"testing"
)

// Library callers (stave-reason inspect policy) do not run the stave
// binary's startup, which registers the AWS provider. InspectPolicy must
// still report the IAM actions a collector needs; run it in a fresh
// process where nothing has registered.
func TestInspectPolicy_WithoutCLI_ReportsRequiredIAM(t *testing.T) {
	if os.Getenv("STAVE_TEST_FRESH_PROCESS") != "1" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestInspectPolicy_WithoutCLI_ReportsRequiredIAM$", "-test.count=1")
		cmd.Env = append(os.Environ(), "STAVE_TEST_FRESH_PROCESS=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("fresh-process run failed: %v\n%s", err, out)
		}
		return
	}
	out, err := InspectPolicy([]byte(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::b/*"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		RequiredIAM []string `json:"required_iam_actions"`
	}
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatal(err)
	}
	if len(got.RequiredIAM) == 0 {
		t.Fatalf("required_iam_actions empty without CLI registration: %s", out)
	}
}
