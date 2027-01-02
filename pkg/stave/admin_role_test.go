package stave_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sufield/stave/pkg/stave"
)

// Full admin rights are one control per kind: ADMIN.001 for users, ADMIN.003 for
// roles. What is asked here is which of them reports, on each asset.
func TestAdminRole(t *testing.T) {
	const acct = "arn:aws:iam::111122223333:"
	for _, c := range []struct{ name, id, typ, kind, policies, findings, undecided string }{
		{"admin role", acct + "role/admin", "aws_iam_role", "role", `"has_admin_access":true`, "ADMIN.003", ""},
		{"other role", acct + "role/reader", "aws_iam_role", "role", `"has_admin_access":false`, "", ""},
		{"role, not collected", acct + "role/unknown", "aws_iam_role", "role", ``, "", "ADMIN.003"},
		{"admin user", acct + "user/admin", "aws_iam_user", "user", `"has_admin_access":true`, "ADMIN.001", ""},
		{"service-linked role", acct + "role/aws-service-role/x.amazonaws.com/R", "aws_iam_role", "role", `"has_admin_access":true`, "", ""},
		{"service-linked role, not collected", acct + "role/aws-service-role/x.amazonaws.com/R", "aws_iam_role", "role", ``, "", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			obs := fmt.Sprintf(`{"schema_version":"obs.v0.1","captured_at":"2026-01-01T00:00:00Z","source":"deployed","assets":[{"id":%q,"type":%q,"vendor":"aws","properties":{"identity":{"kind":%q,"policies":{%s}}}}]}`,
				c.id, c.typ, c.kind, c.policies)
			a, err := stave.Apply(t.Context(), stave.Config{
				Snapshot: strings.NewReader(obs), ControlIDPrefix: "CTL.IAM.POLICY.ADMIN.",
				EvalTime: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), SkipChains: true,
			})
			if err != nil {
				t.Fatal(err)
			}
			check := func(what string, findings []stave.Finding, want string) {
				t.Helper()
				var got []string
				for _, f := range findings {
					got = append(got, strings.TrimPrefix(string(f.ControlID), "CTL.IAM.POLICY."))
				}
				if !slices.Equal(got, strings.Fields(want)) {
					t.Errorf("%s: %v, want [%s]", what, got, want)
				}
			}
			check("findings", a.Findings, c.findings)
			check("undecided", a.Indeterminate, c.undecided)
			// Another kind, or saying that the role is service-linked, would hide the finding. It is no fix.
			noFix := func(path string) bool {
				return strings.Contains(path, "is_service_linked") || strings.Contains(path, "identity.kind")
			}
			for _, f := range a.Findings {
				for _, d := range f.Delta {
					if noFix(d.PropertyPath) {
						t.Errorf("%s: a fix is %s: %s", f.ControlID, d.PropertyPath, d.FixAction)
					}
				}
				for _, ch := range f.Remediation.Changes {
					if noFix(ch.PropertyPath) {
						t.Errorf("%s: a change is %s to %s", f.ControlID, ch.PropertyPath, ch.RequiredValue)
					}
				}
			}
		})
	}
}

// The chain needs both halves on one role: a service trust without SourceArn, and full admin rights.
func TestServiceRoleLateralMovement(t *testing.T) {
	for _, c := range []struct {
		name                string
		admin, arnProtected bool
		fires               bool
	}{
		{"admin role, trust without SourceArn", true, false, true},
		{"admin role, trust with SourceArn", true, true, false},
		{"other role, trust without SourceArn", false, false, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			obs := fmt.Sprintf(`{"schema_version":"obs.v0.1","captured_at":"2026-01-01T00:00:00Z","source":"deployed","assets":[{"id":"arn:aws:iam::111122223333:role/app","type":"aws_iam_role","vendor":"aws","properties":{"identity":{"kind":"role","policies":{"has_admin_access":%t},"trust_policy":{"has_aws_service_principal":true,"source_arn_protected":%t}}}}]}`,
				c.admin, c.arnProtected)
			a, err := stave.Apply(t.Context(), stave.Config{
				Snapshot: strings.NewReader(obs), EvalTime: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
			})
			if err != nil {
				t.Fatal(err)
			}
			fires := slices.ContainsFunc(a.ChainFindings, func(f stave.ChainFinding) bool {
				return f.ChainID == "service_role_lateral_movement"
			})
			if fires != c.fires {
				t.Errorf("fires = %t, want %t", fires, c.fires)
			}
		})
	}
}
