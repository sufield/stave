package validatecmd

import (
	"testing"

	"github.com/sufield/stave/internal/core/controlcheck"
	policy "github.com/sufield/stave/internal/core/controldef"
)

// The IAM enricher derives identity.reconnaissance from the principal's
// policies. Without collected policies it must not write a value: "none"
// would turn missing evidence into a pass and overwrite the collector's own.
func TestReconEnricherKeepsMissingEvidence(t *testing.T) {
	ctl := builtinByIDOrFatal(t, "CTL.IAM.RECON.VICTIM.SELECTION.001")
	verdict := verdictFunc(t)
	const policies = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["iam:ListUsers","iam:ListRoles","iam:GetUserPolicy","iam:GetPolicyVersion","iam:ListAttachedUserPolicies","iam:SimulatePrincipalPolicy"],"Resource":"*"}]}`
	const scp = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}`
	user := func(identity map[string]any) policy.ControlTest {
		return policy.ControlTest{Asset: policy.TestAsset{
			AssetID: "arn:aws:iam::111122223333:user/u", AssetType: "aws_iam_user", Vendor: "aws",
			Properties: map[string]any{"identity": identity},
		}}
	}
	for _, tc := range []struct {
		name     string
		identity map[string]any
		want     string
	}{
		{"recon policies and SCP collected", map[string]any{"policies_json": policies, "scp_json": scp}, controlcheck.Violation},
		{"neither policies nor the recon field", map[string]any{"kind": "user"}, controlcheck.Inconclusive},
		{"collector supplies full, no policies", map[string]any{"reconnaissance": map[string]any{"victim_selection_capability": "full"}}, controlcheck.Violation},
		{"administrator, no SCP in the snapshot", map[string]any{"policies_json": scp}, controlcheck.Violation},
		{"collector supplies full, and the policies allow nothing", map[string]any{
			"policies_json": `{"Statement":[]}`, "reconnaissance": map[string]any{"victim_selection_capability": "full"}}, controlcheck.Violation},
		{"no permissions", map[string]any{"policies_json": `{"Statement":[]}`}, controlcheck.Pass},
		{"boundary without its document", map[string]any{"policies_json": scp, "has_permissions_boundary": true}, controlcheck.Inconclusive},
	} {
		got, err := verdict(ctl, user(tc.identity))
		if err != nil {
			t.Fatal(err)
		}
		if got != tc.want {
			t.Errorf("%s: got %s, want %s", tc.name, got, tc.want)
		}
	}
}
