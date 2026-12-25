package sirfacts

import (
	"slices"
	"strings"
	"testing"

	"github.com/sufield/stave/internal/core/sir"
)

// inline_policies and group_policies are read like attached_policies: the
// same predicates at their own evidence paths, one policies_collected per
// list, plus policy_name and policy_group so an answer can name the policy.
func TestPolicyLists_InlineAndGroup(t *testing.T) {
	const user, role = "arn:aws:iam::000000000000:user/u", "arn:aws:iam::000000000000:role/r"
	trust := `{"Statement":[{"Effect":"Allow","Action":"sts:AssumeRole","Principal":{"AWS":"` + user + `"}}]}`
	doc := &sir.Document{Assets: []sir.AssetFact{
		{ID: user, Type: "aws_iam_user", Vendor: "aws", Properties: map[string]any{"identity": map[string]any{"policies": map[string]any{
			"attached_policies": []any{},
			"inline_policies": []any{map[string]any{"name": "in", "statements": []any{
				map[string]any{"Effect": "Allow", "Action": []any{"sts:AssumeRole"}, "Resource": []any{role}},
			}}},
			"group_policies": []any{map[string]any{"group": "arn:g", "name": "gp", "statements": []any{
				map[string]any{"Effect": "Deny", "NotAction": []any{"s3:*"}, "Resource": []any{"*"},
					"Condition": map[string]any{"StringEquals": map[string]any{"aws:RequestedRegion": "a"}}},
			}}, "not a policy"},
		}}}},
		{ID: role, Type: "aws_iam_role", Vendor: "aws", Properties: map[string]any{"identity": map[string]any{
			"trust_policy_json": trust, "policies": map[string]any{"inline_policies": "oops"}}}},
	}}
	const in = "assets[0].properties.identity.policies.inline_policies"
	const gr = "assets[0].properties.identity.policies.group_policies"
	want := []string{
		"policies_collected|attached|assets[0].properties.identity.policies.attached_policies",
		"policies_collected|inline|" + in,
		"policy_name|in|" + in + "[0].name",
		"has_statement|Allow|" + in + "[0].statements[0]",
		"has_action|sts:AssumeRole|" + in + "[0].statements[0].Action",
		"has_resource|" + role + "|" + in + "[0].statements[0].Resource",
		"can_assume|" + role + "|" + in + "[0].statements[0]",
		"policies_collected|group|" + gr,
		"policy_name|gp|" + gr + "[0].name",
		"policy_group|arn:g|" + gr + "[0].group",
		"has_statement|Deny|" + gr + "[0].statements[0]",
		"has_deny_not_action|s3:*|" + gr + "[0].statements[0].NotAction",
		"has_deny_resource|*|" + gr + "[0].statements[0].Resource",
		"has_condition|StringEquals:aws:RequestedRegion|" + gr + "[0].statements[0].Condition",
		"has_condition_value|StringEquals:aws:RequestedRegion=a|" + gr + "[0].statements[0].Condition",
		"has_statement|unreadable|" + gr + "[1]",
		"has_statement|unreadable|assets[1].properties.identity.policies.inline_policies",
	}
	var got []string
	for _, f := range ExtractFacts(doc) {
		if f.Source == "iam_policy" || strings.Contains(f.Evidence, "_policies") {
			got = append(got, f.Predicate+"|"+f.Object+"|"+f.Evidence)
		}
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("got  %s\nwant %s", strings.Join(got, "\n     "), strings.Join(want, "\n     "))
	}
}
