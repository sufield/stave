package policyexport

import (
	"context"
	"path/filepath"
	"testing"
)

// Identity policies are read from identity.policies_json on IAM user and
// role assets, and a bucket's account from storage.account, so the IAM
// queries can tell same-account grants from cross-account ones.
func TestRun_ReadsIdentityPoliciesAndResourceAccounts(t *testing.T) {
	root := filepath.Join("..", "..", "..", "..", "examples")
	res, err := Run(context.Background(), Config{SnapshotsDir: filepath.Join(root, "iam-multi-hop-trust", "fixtures", "vulnerable", "observations")})
	if err != nil {
		t.Fatal(err)
	}
	const acct = "arn:aws:iam::444455556666:"
	got := map[string]int{}
	for _, d := range res.IdentityPolicies {
		if d.PolicyType != "identity" {
			t.Errorf("%s: policy type %q, want identity", d.SourceAssetID, d.PolicyType)
		}
		got[d.SourceAssetID] = len(d.Statements)
	}
	for _, id := range []string{acct + "user/developer", acct + "role/onboarding-role", acct + "role/operator-role", acct + "role/admin-role"} {
		if got[id] != 1 {
			t.Errorf("identity policy for %s: %d statements, want 1 (have %v)", id, got[id], got)
		}
	}

	res, err = Run(context.Background(), Config{SnapshotsDir: filepath.Join(root, "s3-cross-account-replication-overperm", "fixtures", "writeup-config", "observations")})
	if err != nil {
		t.Fatal(err)
	}
	for bucket, want := range map[string]string{
		"arn:aws:s3:::source-bucket-replication-2023":      "111122223333",
		"arn:aws:s3:::destination-bucket-replication-2023": "444455556666",
	} {
		if res.ResourceAccounts[bucket] != want {
			t.Errorf("account of %s = %q, want %q", bucket, res.ResourceAccounts[bucket], want)
		}
	}
}
