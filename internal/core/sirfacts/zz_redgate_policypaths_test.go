package sirfacts

import (
	"testing"

	"github.com/sufield/stave/internal/core/sir"
)

// Test_RedGate_PolicyPathsMatchAllow is a RED-gate test for the Deny,
// condition and trust-edge projectors. They wrote
// "assets[N].policies.attached_policies[...]" while iamAllowStatementFacts
// writes "assets[N].properties.identity.policies.attached_policies[...]",
// the path the property really has. Every policy fact must name its
// statement the same way, so Evidence and Provenance.PropertyPath resolve
// against the raw observation JSON and group by statement.
func Test_RedGate_PolicyPathsMatchAllow(t *testing.T) {
	const (
		dev   = "arn:aws:iam::111122223333:role/dev"
		admin = "arn:aws:iam::111122223333:role/admin"
	)
	trust := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"sts:AssumeRole","Principal":{"AWS":"` + dev + `"}}]}`
	doc := &sir.Document{Assets: []sir.AssetFact{
		{ID: dev, Type: "aws_iam_role", Vendor: "aws", Properties: map[string]any{"identity": map[string]any{
			"policies": map[string]any{"attached_policies": []any{map[string]any{"statements": []any{
				map[string]any{"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": admin,
					"Condition": map[string]any{"StringEquals": map[string]any{"aws:RequestedRegion": "us-east-1"}}},
				map[string]any{"Effect": "Deny", "Action": "iam:PassRole", "Resource": "*",
					"Condition": map[string]any{"Bool": map[string]any{"aws:MultiFactorAuthPresent": "false"}}},
			}}}},
		}}},
		{ID: admin, Type: "aws_iam_role", Vendor: "aws", Properties: map[string]any{"identity": map[string]any{
			"trust_policy_json": trust,
		}}},
	}}

	const base = "assets[0].properties.identity.policies.attached_policies[0]"
	want := map[string]string{ // predicate|object → Evidence
		"has_action|sts:AssumeRole":                                      base + ".statements[0].Action",
		"has_condition|StringEquals:aws:RequestedRegion":                 base + ".statements[0].Condition",
		"has_condition_value|StringEquals:aws:RequestedRegion=us-east-1": base + ".statements[0].Condition",
		"can_assume|" + admin:                                            base + ".statements[0]",
		"has_deny_action|iam:PassRole":                                   base + ".statements[1].Action",
		"has_deny_resource|*":                                            base + ".statements[1].Resource",
		"has_condition|Bool:aws:MultiFactorAuthPresent":                  base + ".statements[1].Condition",
	}
	seen := map[string]bool{}
	for _, f := range ExtractFacts(doc) {
		key := f.Predicate + "|" + f.Object
		evid, ok := want[key]
		if !ok || (f.Predicate == "can_assume" && f.Source != "trust_edge") {
			continue
		}
		seen[key] = true
		if f.Evidence != evid {
			t.Errorf("%s: Evidence\n got  %q\n want %q", key, f.Evidence, evid)
		}
		if f.Provenance == nil || f.Provenance.PropertyPath != stripIndexPrefix(evid) {
			t.Errorf("%s: PropertyPath %+v, want %q", key, f.Provenance, stripIndexPrefix(evid))
		}
	}
	for key := range want {
		if !seen[key] {
			t.Errorf("no %s fact emitted", key)
		}
	}
}
