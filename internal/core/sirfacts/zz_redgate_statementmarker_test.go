package sirfacts

import (
	"slices"
	"testing"

	"github.com/sufield/stave/internal/core/sir"
)

// Test_RedGate_EveryStatementIsVisible is a RED-gate test: a statement
// that uses only NotAction and NotResource, or whose Effect or fields
// cannot be read, left no fact, so a reasoning engine could not tell it
// was there and could answer "safe" without it. Every attached statement
// now has a has_statement marker (Allow, Deny or unreadable) at its
// position, and NotAction / NotResource are exported like Action and
// Resource.
func Test_RedGate_EveryStatementIsVisible(t *testing.T) {
	const user = "arn:aws:iam::111122223333:user/u"
	doc := &sir.Document{Assets: []sir.AssetFact{{ID: user, Type: "aws_iam_user", Vendor: "aws",
		Properties: map[string]any{"identity": map[string]any{"policies": map[string]any{
			"has_inline_policies": true,
			"attached_policies": []any{
				map[string]any{"statements": []any{
					map[string]any{"Effect": "Allow", "NotAction": "s3:*", "NotResource": "arn:aws:s3:::b"},
					map[string]any{"Effect": "Deny", "NotAction": []any{"iam:Get*", "iam:List*"}, "Resource": "*"},
					map[string]any{"Action": "iam:PassRole", "Resource": "*"}, // no Effect
					"not a statement", // not an object
					map[string]any{"Effect": "Allow", "Action": []any{"iam:PassRole", 5.0}, "Resource": "*"}, // bad Action entry
					map[string]any{"Effect": "allow", "Action": "iam:PassRole", "Resource": "*"},             // Effect is case-sensitive
					map[string]any{"Effect": "Deny", "Action": "*", "NotResource": []any{"arn:aws:s3:::b"}},
					map[string]any{"Effect": "Allow", "Action": "*", "Resource": "*", "Condition": "bad"},
					map[string]any{"Effect": "Deny", "Resource": "*"},                     // no Action or NotAction
					map[string]any{"Effect": "Allow", "Action": []any{}, "Resource": "*"}, // empty list is missing
					map[string]any{"Effect": "Allow", "Action": "iam:PassRole"},           // no Resource or NotResource // Condition not an object
				}},
				map[string]any{"statements": "not a list"},
			},
		}}}}}}

	const base = "assets[0].properties.identity.policies.attached_policies[0].statements"
	want := []string{
		"has_statement|Allow|" + base + "[0]",
		"has_not_action|s3:*|" + base + "[0].NotAction",
		"has_not_resource|arn:aws:s3:::b|" + base + "[0].NotResource",
		"has_statement|Deny|" + base + "[1]",
		"has_deny_not_action|iam:Get*|" + base + "[1].NotAction",
		"has_deny_not_action|iam:List*|" + base + "[1].NotAction",
		"has_statement|unreadable|" + base + "[2]",
		"has_statement|unreadable|" + base + "[3]",
		"has_statement|unreadable|" + base + "[4]",
		"has_statement|unreadable|" + base + "[5]",
		"has_statement|Deny|" + base + "[6]",
		"has_deny_not_resource|arn:aws:s3:::b|" + base + "[6].NotResource",
		"has_statement|unreadable|" + base + "[7]",
		"has_statement|unreadable|" + base + "[8]",
		"has_statement|unreadable|" + base + "[9]",
		"has_statement|unreadable|" + base + "[10]",
		"policies_collected|attached|assets[0].properties.identity.policies.attached_policies",
		"has_statement|unreadable|assets[0].properties.identity.policies.attached_policies[1]",
	}
	newPredicates := []string{"has_statement", "policies_collected", "has_not_action", "has_not_resource", "has_deny_not_action", "has_deny_not_resource"}
	var got []string
	for _, f := range ExtractFacts(doc) {
		if !slices.Contains(newPredicates, f.Predicate) {
			continue
		}
		if f.Source != "iam_policy" {
			t.Errorf("%s %s: source %q, want iam_policy", f.Predicate, f.Object, f.Source)
		}
		if f.Provenance == nil || f.Provenance.PropertyPath != stripIndexPrefix(f.Evidence) {
			t.Errorf("%s %s: PropertyPath %+v", f.Predicate, f.Object, f.Provenance)
		}
		got = append(got, f.Predicate+"|"+f.Object+"|"+f.Evidence)
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("statement facts\n got  %q\n want %q", got, want)
	}
}

// Test_RedGate_UnreadableAttachedList: an attached_policies value that is
// not a list still leaves a marker, so the principal is not read as having
// no statements; it gets no policies_collected. An empty list gets
// policies_collected and nothing else, and an absent list gets neither.
func Test_RedGate_UnreadableAttachedList(t *testing.T) {
	cases := map[string]struct {
		policies map[string]any
		want     []string
	}{
		"not a list": {map[string]any{"attached_policies": "oops"},
			[]string{"has_statement|unreadable|assets[0].properties.identity.policies.attached_policies"}},
		"empty list": {map[string]any{"attached_policies": []any{}},
			[]string{"policies_collected|attached|assets[0].properties.identity.policies.attached_policies"}},
		"absent": {map[string]any{"has_inline_policies": false}, nil},
	}
	for name, c := range cases {
		doc := &sir.Document{Assets: []sir.AssetFact{{ID: "arn:aws:iam::1:role/r", Type: "aws_iam_role", Vendor: "aws",
			Properties: map[string]any{"identity": map[string]any{"policies": c.policies}}}}}
		var got []string
		for _, f := range ExtractFacts(doc) {
			if f.Predicate == "has_statement" || f.Predicate == "policies_collected" {
				got = append(got, f.Predicate+"|"+f.Object+"|"+f.Evidence)
			}
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: got %q, want %q", name, got, c.want)
		}
	}
}
