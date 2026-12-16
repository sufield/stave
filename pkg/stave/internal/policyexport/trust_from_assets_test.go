package policyexport

import (
	"context"
	"path/filepath"
	"testing"
)

// Snapshots record IAM roles as assets (type aws_iam_role) with the
// trust document at identity.trust_policy_json. The export must read it
// there, not only from the snapshot's identities list, or no role chain
// reaches the reasoning queries.
func TestRun_ReadsTrustPoliciesFromRoleAssets(t *testing.T) {
	dir := filepath.Join("..", "..", "..", "..", "examples", "iam-multi-hop-trust", "fixtures", "vulnerable", "observations")
	res, err := Run(context.Background(), Config{SnapshotsDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	const acct = "arn:aws:iam::444455556666:"
	wantTrust := []string{acct + "role/admin-role", acct + "role/onboarding-role", acct + "role/operator-role"}
	var gotTrust []string
	for _, d := range res.TrustPolicies {
		gotTrust = append(gotTrust, d.SourceAssetID)
	}
	if len(gotTrust) != len(wantTrust) {
		t.Fatalf("trust policies = %v, want %v", gotTrust, wantTrust)
	}
	for i := range wantTrust {
		if gotTrust[i] != wantTrust[i] {
			t.Fatalf("trust policies = %v, want %v", gotTrust, wantTrust)
		}
	}
	edges := map[string]bool{}
	for _, e := range res.AssetRelationships {
		if e.Relationship == "assumes" {
			edges[e.FromAssetID+" -> "+e.ToAssetID] = true
		}
	}
	for _, want := range []string{
		acct + "user/developer -> " + acct + "role/onboarding-role",
		acct + "role/onboarding-role -> " + acct + "role/operator-role",
		acct + "role/operator-role -> " + acct + "role/admin-role",
	} {
		if !edges[want] {
			t.Errorf("missing assumes edge %s; have %v", want, edges)
		}
	}
}
