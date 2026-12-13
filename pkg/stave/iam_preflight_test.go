package stave

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/sufield/stave/internal/core/contracts"
)

const preflightTestdata = "../../cmd/iam/testdata"

func preflightIDs(fs []PreflightFinding) []string {
	var ids []string
	for _, f := range fs {
		ids = append(ids, f.ControlID)
	}
	return ids
}

func runPreflightTest(t *testing.T, cfg PreflightConfig) *PreflightResult {
	t.Helper()
	res, err := Preflight(context.Background(), cfg)
	if err != nil {
		t.Fatalf("Preflight: %v", err)
	}
	return res
}

func TestPreflight_AdminPolicyAsUser_FiresAdminControl(t *testing.T) {
	res := runPreflightTest(t, PreflightConfig{PolicyPath: filepath.Join(preflightTestdata, "admin.json"), As: "user"})
	if !slices.Contains(preflightIDs(res.Findings), "CTL.IAM.POLICY.ADMIN.001") {
		t.Fatalf("admin policy did not fire CTL.IAM.POLICY.ADMIN.001; got %v", preflightIDs(res.Findings))
	}
	for _, f := range res.Findings {
		if f.ControlID == "CTL.IAM.POLICY.ADMIN.001" && !slices.Contains(f.Statements, "Everything") {
			t.Errorf("finding should name statement Everything, got %v", f.Statements)
		}
	}
}

func TestPreflight_Escalation_NamesTheStatement(t *testing.T) {
	res := runPreflightTest(t, PreflightConfig{PolicyPath: filepath.Join(preflightTestdata, "escalation.json")})
	if got := preflightIDs(res.Findings); !slices.Equal(got, []string{"CTL.IAM.ESCALATE.CREATEPOLICYVERSION.001"}) {
		t.Fatalf("findings = %v, want only CREATEPOLICYVERSION", got)
	}
	if got := res.Findings[0].Statements; !slices.Equal(got, []string{"ManagePolicies"}) {
		t.Errorf("statements = %v, want [ManagePolicies]", got)
	}
}

func TestPreflight_LeastPrivilege_NoFindings(t *testing.T) {
	res := runPreflightTest(t, PreflightConfig{PolicyPath: filepath.Join(preflightTestdata, "least-privilege.json")})
	if len(res.Findings) != 0 {
		t.Fatalf("least-privilege policy has findings: %v", preflightIDs(res.Findings))
	}
	if res.Undecided == 0 {
		t.Error("expected controls that need account context to be counted, got 0")
	}
}

func TestPreflight_OIDCWildcardSubject_FiresTrustControls(t *testing.T) {
	res := runPreflightTest(t, PreflightConfig{
		PolicyPath: filepath.Join(preflightTestdata, "least-privilege.json"),
		TrustPath:  filepath.Join(preflightTestdata, "oidc-wildcard-sub.trust.json"),
	})
	got := preflightIDs(res.Findings)
	for _, want := range []string{"CTL.IAM.TRUST.OIDC.001", "CTL.IAM.TRUST.OIDC.002"} {
		if !slices.Contains(got, want) {
			t.Errorf("missing %s; got %v", want, got)
		}
	}
}

func TestPreflight_Loop_ReportsNewAndFixed(t *testing.T) {
	dir := t.TempDir()
	policy := filepath.Join(dir, "policy.json")
	cfg := PreflightConfig{PolicyPath: policy, StateDir: filepath.Join(dir, "state")}
	write := func(name string) {
		data, err := os.ReadFile(filepath.Join(preflightTestdata, name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(policy, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	write("escalation.json")
	if res := runPreflightTest(t, cfg); res.Compared {
		t.Fatal("first run should have nothing to compare with")
	}
	write("least-privilege.json")
	res := runPreflightTest(t, cfg)
	if !res.Compared || !slices.Equal(preflightIDs(res.Fixed), []string{"CTL.IAM.ESCALATE.CREATEPOLICYVERSION.001"}) || len(res.New) != 0 {
		t.Fatalf("after fixing: compared=%v fixed=%v new=%v", res.Compared, preflightIDs(res.Fixed), preflightIDs(res.New))
	}
	write("escalation.json")
	res = runPreflightTest(t, cfg)
	if !slices.Equal(preflightIDs(res.New), []string{"CTL.IAM.ESCALATE.CREATEPOLICYVERSION.001"}) || len(res.Fixed) != 0 {
		t.Fatalf("after reintroducing: new=%v fixed=%v", preflightIDs(res.New), preflightIDs(res.Fixed))
	}
}

func TestPreflight_InvalidPolicy_CarriesFixAndReason(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{
		"broken.json":  `{"Statement":[{"Effect":"Allow",`,
		"nostmt.json":  `{"Version":"2012-10-17"}`,
		"empty.json":   ``,
		"missing.json": "",
	} {
		path := filepath.Join(dir, name)
		if name != "missing.json" {
			if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		_, err := Preflight(context.Background(), PreflightConfig{PolicyPath: path})
		var fe *contracts.FixableError
		if !errors.As(err, &fe) || fe.Fix == "" || fe.Reason == "" {
			t.Errorf("%s: want a FixableError with fix and reason, got %v", name, err)
		}
		if !errors.Is(err, contracts.ErrInvalidInput) {
			t.Errorf("%s: error should map to an input error (exit 2), got %v", name, err)
		}
	}
}

func TestParsePolicyInput_AcceptsStatementArrayAndSingleStatement(t *testing.T) {
	for name, body := range map[string]string{
		"array":  `[{"Effect":"Allow","Action":"iam:CreatePolicyVersion","Resource":"*"}]`,
		"single": `{"Effect":"Allow","Action":"iam:CreatePolicyVersion","Resource":"*"}`,
	} {
		doc, err := parsePolicyInput([]byte(body), "policy", name)
		if err != nil || len(doc.Statement) != 1 {
			t.Fatalf("%s: doc=%+v err=%v", name, doc, err)
		}
		p := projectPolicy("role", doc, nil, "")
		esc := p.identity["escalation"].(map[string]any)
		if esc["create_policy_version"].(map[string]any)["present"] != true {
			t.Errorf("%s: create_policy_version not derived", name)
		}
	}
}

func TestPreflight_NotAction_GrantsEverythingNotExcluded(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	// Allows every action except S3: that includes all of IAM, so it is
	// admin-equivalent and opens every escalation path.
	allButS3 := write("all-but-s3.json", `{"Statement":[{"Sid":"AllButS3","Effect":"Allow","NotAction":"s3:*","Resource":"*"}]}`)
	res := runPreflightTest(t, PreflightConfig{PolicyPath: allButS3, As: "user"})
	got := preflightIDs(res.Findings)
	for _, want := range []string{"CTL.IAM.POLICY.ADMIN.001", "CTL.IAM.ESCALATE.CREATEPOLICYVERSION.001"} {
		if !slices.Contains(got, want) {
			t.Errorf("NotAction s3:* should fire %s; got %v", want, got)
		}
	}

	// Allows every action except IAM: no IAM self-escalation, not admin.
	allButIAM := write("all-but-iam.json", `{"Statement":[{"Effect":"Allow","NotAction":"iam:*","Resource":"*"}]}`)
	res = runPreflightTest(t, PreflightConfig{PolicyPath: allButIAM, As: "user"})
	for _, id := range preflightIDs(res.Findings) {
		if id == "CTL.IAM.POLICY.ADMIN.001" || id == "CTL.IAM.ESCALATE.CREATEPOLICYVERSION.001" {
			t.Errorf("NotAction iam:* excludes IAM actions but fired %s", id)
		}
	}
}

func TestPreflight_Stdin_ReadsPolicyAndSkipsComparison(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(preflightTestdata, "escalation.json"))
	if err != nil {
		t.Fatal(err)
	}
	state := filepath.Join(t.TempDir(), "state")
	cfg := PreflightConfig{PolicyPath: "-", PolicyReader: strings.NewReader(string(data)), StateDir: state}
	res := runPreflightTest(t, cfg)
	if !slices.Equal(preflightIDs(res.Findings), []string{"CTL.IAM.ESCALATE.CREATEPOLICYVERSION.001"}) {
		t.Fatalf("stdin findings = %v", preflightIDs(res.Findings))
	}
	if res.Compared || res.PolicyPath != "stdin" {
		t.Errorf("stdin run: compared=%v path=%q, want false and \"stdin\"", res.Compared, res.PolicyPath)
	}
	if _, err := os.Stat(state); !os.IsNotExist(err) {
		t.Errorf("stdin run should not save state, but %s exists", state)
	}
}
