package iam

import (
	"encoding/json"
	"testing"

	"github.com/sufield/stave/internal/core/asset"
)

const readAllPolicies = `["iam:ListUsers","iam:ListRoles","iam:GetUserPolicy","iam:GetPolicyVersion","iam:ListAttachedUserPolicies"]`

func policyDoc(effect, action string) string {
	return `{"Effect":"` + effect + `","Action":` + action + `,"Resource":"*"}`
}

func policyJSON(statements ...string) string {
	out := `{"Statement":[`
	for i, s := range statements {
		if i > 0 {
			out += ","
		}
		out += s
	}
	return out + `]}`
}

// What a user can see of the IAM policies of others. want is "" when the field
// must be absent, so that the control is undecided.
func TestVictimSelectionCapability(t *testing.T) {
	all := policyJSON(policyDoc("Allow", `"*"`))
	read := policyJSON(policyDoc("Allow", readAllPolicies))
	for name, tc := range map[string]struct {
		identity map[string]any
		want     string
	}{
		"administrator":               {map[string]any{"policies_json": all, "scp_json": all}, "full"},
		"iam:*":                       {map[string]any{"policies_json": policyJSON(policyDoc("Allow", `"iam:*"`)), "scp_json": all}, "full"},
		"iam:List* and iam:Get*":      {map[string]any{"policies_json": policyJSON(policyDoc("Allow", `["iam:List*","IAM:get*"]`)), "scp_json": all}, "partial"},
		"wildcards inside the name":   {map[string]any{"policies_json": policyJSON(policyDoc("Allow", `["iam:List*s","iam:Get*olicy*","iam:ListRole?"]`)), "scp_json": all}, "partial"},
		"NotAction s3":                {map[string]any{"policies_json": `{"Statement":[{"Effect":"Allow","NotAction":"s3:*","Resource":"*"}]}`}, "full"},
		"NotAction iam":               {map[string]any{"policies_json": `{"Statement":[{"Effect":"Allow","NotAction":"iam:*","Resource":"*"}]}`}, "none"},
		"no permissions":              {map[string]any{"policies_json": `{"Statement":[]}`, "scp_json": all}, "none"},
		"no permissions, no SCP":      {map[string]any{"policies_json": `{"Statement":[]}`}, "none"},
		"no SCP":                      {map[string]any{"policies_json": read}, "partial"},
		"administrator, no SCP":       {map[string]any{"policies_json": all}, "full"},
		"SCP without iam":             {map[string]any{"policies_json": all, "scp_json": policyJSON(policyDoc("Allow", `"sqs:*"`))}, "none"},
		"SCP denies all but iam":      {map[string]any{"policies_json": all, "scp_json": policyJSON(policyDoc("Allow", `"*"`), `{"Effect":"Deny","NotAction":"iam:*","Resource":"*"}`)}, "full"},
		"administrator with Deny":     {map[string]any{"policies_json": policyJSON(policyDoc("Allow", `"*"`), policyDoc("Deny", `"iam:List*"`))}, "blind"},
		"Deny of one role only":       {map[string]any{"policies_json": policyJSON(policyDoc("Allow", `"*"`), `{"Effect":"Deny","Action":"iam:*","Resource":"arn:aws:iam::111122223333:role/x"}`)}, "full"},
		"Deny outside one path":       {map[string]any{"policies_json": policyJSON(policyDoc("Allow", `"*"`), `{"Effect":"Deny","Action":"iam:*","NotResource":"arn:aws:iam::111122223333:user/team/*"}`)}, "full"},
		"Deny with a condition":       {map[string]any{"policies_json": policyJSON(policyDoc("Allow", `"*"`), `{"Effect":"Deny","Action":"iam:*","Resource":"*","Condition":{"Bool":{"aws:MultiFactorAuthPresent":"false"}}}`)}, "full"},
		"boundary allows the reads":   {map[string]any{"policies_json": all, "has_permissions_boundary": true, "boundary_json": read}, "partial"},
		"boundary allows only sqs":    {map[string]any{"policies_json": all, "has_permissions_boundary": true, "boundary_json": policyJSON(policyDoc("Allow", `"sqs:*"`))}, "none"},
		"boundary not collected":      {map[string]any{"policies_json": read, "has_permissions_boundary": true}, ""},
		"policies not collected":      {map[string]any{"scp_json": all}, ""},
		"policies that can't be read": {map[string]any{"policies_json": "{", "scp_json": all}, ""},
		"SCP that can't be read":      {map[string]any{"policies_json": read, "scp_json": "{"}, ""},
		"collector: full":             {map[string]any{"policies_json": `{"Statement":[]}`, "reconnaissance": map[string]any{"victim_selection_capability": "full"}}, "full"},
		"collector: full, no data":    {map[string]any{"reconnaissance": map[string]any{"victim_selection_capability": "full"}}, "full"},
		"collector: one of the facts": {map[string]any{"policies_json": read, "reconnaissance": map[string]any{"can_simulate_policies": true}}, "full"},
	} {
		t.Run(name, func(t *testing.T) {
			var onAsset, onIdentity map[string]any
			raw, err := json.Marshal(map[string]any{"identity": tc.identity})
			if err != nil {
				t.Fatal(err)
			}
			if json.Unmarshal(raw, &onAsset) != nil || json.Unmarshal(raw, &onIdentity) != nil {
				t.Fatal("copy of the properties")
			}
			snap := &asset.Snapshot{
				Assets:     []asset.Asset{{ID: "arn:aws:iam::111122223333:user/a", Type: "aws_iam_user", Vendor: "aws", Properties: onAsset}},
				Identities: []asset.CloudIdentity{{ID: "arn:aws:iam::111122223333:user/i", Type: "aws_iam_user", Vendor: "aws", Properties: onIdentity}},
			}
			ProjectChainProperties(snap)
			for where, props := range map[string]map[string]any{"asset": snap.Assets[0].Properties, "identity": snap.Identities[0].Properties} {
				if got := stringProperty(props, "identity", "reconnaissance", "victim_selection_capability"); got != tc.want {
					t.Errorf("%s: capability = %q, want %q", where, got, tc.want)
				}
			}
		})
	}
}

// Stave adds a chain that it finds. It never writes that there is none, because
// it doesn't know whether all roles and resources were collected, and it leaves
// the value of the collector alone.
func TestChainProjectionKeepsTheCollectorsValue(t *testing.T) {
	flag := func(snap *asset.Snapshot, arn string) (any, bool) {
		return walkProperty(propsForPrincipal(t, snap, arn), []string{"identity", "escalation", "confused_lambda_invoke", "present"})
	}
	const exec, dev = "arn:aws:iam::111122223333:role/legacy-lambda-exec", "arn:aws:iam::111122223333:role/dev"
	snap := snapshotForProjector(t)
	ProjectChainProperties(snap)
	if v, ok := flag(snap, exec); ok {
		t.Errorf("no chain found: present = %v, want it absent", v)
	}
	for arn, value := range map[string]bool{exec: true, dev: false} {
		snap = snapshotForProjector(t)
		mutateNested(propsForPrincipal(t, snap, arn), []string{"identity", "escalation", "confused_lambda_invoke"}, map[string]any{"present": value})
		ProjectChainProperties(snap)
		if v, _ := flag(snap, arn); v != value {
			t.Errorf("%s: the collector wrote %v, now %v", arn, value, v)
		}
	}
}

// A boundary narrower than the grant leaves the part that both allow.
func TestResolve_NarrowerCeilingKeepsTheOverlap(t *testing.T) {
	iamOnly := mustParse(t, `{"Statement":[{"Effect":"Allow","Action":"iam:*","Resource":"*"}]}`)
	got := Resolve(ResolutionInput{
		PrincipalARN:     "arn:aws:iam::111122223333:role/r",
		IdentityPolicies: []PolicyDocument{mustParse(t, `{"Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}`)},
		SCPPresent:       true, BoundaryPresent: true, BoundaryPolicy: &iamOnly,
	})
	if !got.IsAdmin || len(got.EffectiveAllow) != 1 || got.EffectiveAllow[0].Action != "iam:*" {
		t.Errorf("level %s, allowed %+v; want admin with iam:*", got.PrivilegeLevel, got.EffectiveAllow)
	}
	for policy, want := range map[string]PrivilegeLevel{
		`{"Statement":[{"Effect":"Allow","NotAction":"s3:*","Resource":"*"}]}`:  PrivilegeLevelAdmin,
		`{"Statement":[{"Effect":"Allow","NotAction":"iam:*","Resource":"*"}]}`: PrivilegeLevelElevated,
	} {
		got := Resolve(ResolutionInput{IdentityPolicies: []PolicyDocument{mustParse(t, policy)}, SCPPresent: true})
		if got.PrivilegeLevel != want {
			t.Errorf("%s: level %s, want %s", policy, got.PrivilegeLevel, want)
		}
	}
}
