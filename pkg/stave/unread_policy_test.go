package stave

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// A policy that can't be read costs only the facts that depend on it: the
// report names it, and the other findings keep their fact IDs.
func TestApplyNamesAnUnreadPolicy(t *testing.T) {
	const (
		dev   = "arn:aws:iam::111111111111:role/dev"
		admin = "arn:aws:iam::111111111111:role/admin"
		other = "arn:aws:iam::111111111111:role/other"
	)
	assume := func(to string) string {
		return fmt.Sprintf(`{\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"sts:AssumeRole\",\"Resource\":\"%s\"}]}`, to)
	}
	trust := func(from string) string {
		return fmt.Sprintf(`{\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":{\"AWS\":\"%s\"},\"Action\":\"sts:AssumeRole\"}]}`, from)
	}
	apply := func(otherPolicy string) *Assessment {
		t.Helper()
		role := func(id, policy, trust string) string {
			identity := `"kind":"role","policies":{"has_admin_access":true},"policies_json":"` + policy + `","trust_policy_json":"` + trust + `"`
			return `{"id":"` + id + `","type":"aws_iam_role","vendor":"aws","properties":{"identity":{` + identity + `}}}`
		}
		roles := strings.Join([]string{role(dev, assume(admin), ""), role(admin, "", trust(dev)), role(other, otherPolicy, "")}, ",")
		day := func(date string) string {
			return `{"schema_version":"obs.v0.1","captured_at":"` + date + `T00:00:00Z","assets":[` + roles + `],"identities":[` + roles + `]}`
		}
		dir := t.TempDir()
		for _, date := range []string{"2026-01-01", "2026-01-15"} {
			if err := os.WriteFile(filepath.Join(dir, date+".json"), []byte(day(date)), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		a, err := Apply(t.Context(), Config{
			SnapshotsDir:    dir,
			EvalTime:        time.Date(2026, 1, 16, 0, 0, 0, 0, time.UTC),
			ControlIDPrefix: "CTL.IAM.POLICY.ADMIN.003",
		})
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	ids := func(a *Assessment, id string) []string {
		for i := range a.Findings {
			if string(a.Findings[i].AssetID) == id {
				return a.Findings[i].ContributingFactIDs
			}
		}
		t.Fatalf("no finding for %s", id)
		return nil
	}
	read, unread := apply(assume(admin)), apply(`{\"Statement\": [`)
	if len(read.UnreadPolicies) != 0 || read.UnreadPolicies == nil {
		t.Errorf("readable policies: %#v, want an empty list", read.UnreadPolicies)
	}
	want := []UnreadPolicy{{AssetID: other, AssetType: "aws_iam_role", Field: "identity.policies_json"}}
	if !slices.Equal(unread.UnreadPolicies, want) {
		t.Errorf("UnreadPolicies = %+v, want %+v", unread.UnreadPolicies, want)
	}
	for _, id := range []string{dev, admin} {
		if got, want := ids(unread, id), ids(read, id); len(want) == 0 || !slices.Equal(got, want) {
			t.Errorf("%s: fact IDs %v, want %v", id, got, want)
		}
	}
	if got := ids(unread, other); len(got) == 0 {
		t.Errorf("%s has no fact IDs, though its type was read", other)
	}
}
