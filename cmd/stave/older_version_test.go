package main

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

// The evaluation and the baseline in testdata/older_version are from Stave
// 7c1cad40, before 79 chains got new rules and seven of them new IDs.
// oldRules are the rules that those chains had then, in the form that newer
// versions save.
const oldRules = `[
	{"chain": "ec2_to_rds_lateral", "controls": ["CTL.VPC.SG.EGRESS.001", "CTL.RDS.SG.BROAD.001"], "escalation_threshold": 2, "scope": "account", "scope_field": "properties.network.vpc_id"},
	{"chain": "sagemaker_notebook_exposure", "controls": ["CTL.SAGEMAKER.NOTEBOOK.INTERNET.001", "CTL.SAGEMAKER.NOTEBOOK.ROOT.001", "CTL.SAGEMAKER.NOTEBOOK.ENCRYPT.001"], "escalation_threshold": 2},
	{"chain": "efs_phi_exposure_path", "controls": ["CTL.EFS.ENCRYPT.CMK.001", "CTL.EFS.POLICY.DENYROOT.001", "CTL.EFS.BACKUP.001"], "escalation_threshold": 2},
	{"chain": "eol_database_phi_exposure", "controls": ["CTL.RDS.ENGINE.EOL.001", "CTL.RDS.ENCRYPT.001", "CTL.RDS.PUBLIC.001"], "escalation_threshold": 2},
	{"chain": "cloudflare_production_misconfiguration", "controls": ["CTL.CLOUDFLARE.ZONE.DEVMODE.001", "CTL.CLOUDFLARE.ZONE.SSL.001", "CTL.CLOUDFLARE.ZONE.HSTS.001"], "escalation_threshold": 2},
	{"chain": "unsigned_production_image", "controls": ["CTL.ECR.SIGNING.001", "CTL.ECR.SCAN.001", "CTL.ECS.TASKMETADATA.001"], "escalation_threshold": 2, "scope": "account"},
	{"chain": "lambda_shadow_admin", "controls": ["CTL.LAMBDA.PASSROLE.001", "CTL.LAMBDA.UPDATECODE.SCOPE.001"], "escalation_threshold": 2},
	{"chain": "sagemaker_notebook_to_production", "controls": ["CTL.SAGEMAKER.NOTEBOOK.OVERPERM.PASSROLE.001", "CTL.SAGEMAKER.NOTEBOOK.INTERNET.001", "CTL.SAGEMAKER.NOTEBOOK.ROOT.001"], "escalation_threshold": 3},
	{"chain": "shadow_admin_by_accumulation", "controls": ["CTL.IAM.ROLE.PERMISSIONDRIFT.001", "CTL.IAM.ROLE.CATEGORYMIX.001", "CTL.IAM.ROLE.INTENTMISMATCH.001"], "escalation_threshold": 2}
]`

// chainAnswers says for each chain in which list of a comparison it is.
func chainAnswers(t *testing.T, out []byte) map[string]string {
	t.Helper()
	var report map[string]json.RawMessage
	if err := json.Unmarshal(out, &report); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	in := map[string]string{}
	for _, name := range []string{"new", "resolved", "unchanged", "not_seen", "undecided"} {
		var list []struct{ Chain, Reason string }
		if err := json.Unmarshal(report[name], &list); err != nil {
			t.Fatal(err)
		}
		for _, f := range list {
			if f.Chain != "" {
				in[f.Chain] = strings.TrimSpace(name + " " + f.Reason)
			}
		}
	}
	return in
}

// TestResultsFromAnOlderVersion compares files that an older Stave saved with
// new results. A chain is resolved only if it was fixed, not because its rule
// or its ID changed.
func TestResultsFromAnOlderVersion(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("runs the stave binary")
	}
	const dir = "testdata/older_version"
	const older, changed = "undecided its controls still fail, and the file doesn't say", "undecided its controls still fail, but its rule changed"
	snapshot := readFile(t, filepath.Join(dir, "snapshot.json"))
	edit := func(pairs ...string) string {
		t.Helper()
		for i := 0; i < len(pairs); i += 2 {
			if !strings.Contains(snapshot, pairs[i]) {
				t.Fatalf("the snapshot has no %s", pairs[i])
			}
		}
		return strings.NewReplacer(pairs...).Replace(snapshot)
	}
	renamed := map[string]string{
		"eol_database_phi_exposure":              "eol_database_unencrypted_or_public",
		"efs_phi_exposure_path":                  "efs_root_access_not_denied",
		"cloudflare_production_misconfiguration": "cloudflare_devmode_weak_tls",
		"unsigned_production_image":              "unsigned_image_overprivileged_role",
		"lambda_shadow_admin":                    "lambda_code_change_passes_any_role",
		"sagemaker_notebook_to_production":       "sagemaker_notebook_passes_any_role",
		"shadow_admin_by_accumulation":           "role_outgrew_its_purpose",
	}
	apply := func(t *testing.T, snapshot string) string {
		t.Helper()
		in := t.TempDir()
		writeFile(t, filepath.Join(in, "now.json"), []byte(snapshot))
		out, _ := runStave(t, "apply", "--observations", in, "--max-unsafe", "0s", "--eval-time", "2026-01-02T00:00:00Z", "--include-atomic", "-f", "json")
		path := filepath.Join(t.TempDir(), "eval.json")
		writeFile(t, path, out)
		return path
	}
	// withRules is the old evaluation, as if its Stave had saved its rules.
	var eval map[string]json.RawMessage
	if err := json.Unmarshal([]byte(readFile(t, filepath.Join(dir, "evaluation.json"))), &eval); err != nil {
		t.Fatal(err)
	}
	eval["chain_rules"] = json.RawMessage(oldRules)
	data, err := json.Marshal(eval)
	if err != nil {
		t.Fatal(err)
	}
	withRules := filepath.Join(t.TempDir(), "with-rules.json")
	writeFile(t, withRules, data)

	for _, tc := range []struct {
		name, now string
		old, new  map[string]string // the answer with old and new files

	}{
		{
			name: "nothing fixed", now: snapshot,
			old: map[string]string{"sagemaker_notebook_exposure": older, "ec2_to_rds_lateral": "unchanged"},
			new: map[string]string{"sagemaker_notebook_exposure": changed, "ec2_to_rds_lateral": "unchanged"},
		},
		{
			name: "one of three controls fixed, and the old rule still holds", now: edit(`"deny_root_access": false`, `"deny_root_access": true`),
			old: map[string]string{"efs_phi_exposure_path": older}, new: map[string]string{"efs_phi_exposure_path": changed},
		},
		{
			name: "the security group moved to another VPC", now: edit(`"security_group", "vpc_id": "vpc-1"`, `"security_group", "vpc_id": "vpc-2"`),
			old: map[string]string{"ec2_to_rds_lateral": older}, new: map[string]string{"ec2_to_rds_lateral": "resolved"},
		},
		{
			name: "fixed", now: edit(`"root_access_enabled": true`, `"root_access_enabled": false`, `"is_eol": true`, `"is_eol": false`,
				`"deny_root_access": false`, `"deny_root_access": true`, `"kms_key_type": "aws_managed"`, `"kms_key_type": "customer_managed"`,
				`"development_mode": true`, `"development_mode": false`, `"ssl_mode_is_strict": false`, `"ssl_mode_is_strict": true`,
				`"is_overprivileged": true`, `"is_overprivileged": false`, `"enforced": false`, `"enforced": true`, `"has_broad_sg_ingress": true`, `"has_broad_sg_ingress": false`,
				`"has_wildcard_passrole": true`, `"has_wildcard_passrole": false`, `"broadly_granted": true`, `"broadly_granted": false`, `"has_passrole": true`, `"has_passrole": false`,
				`"threshold_exceeded": true`, `"threshold_exceeded": false`, `"has_incompatible_categories": true`, `"has_incompatible_categories": false`, `"has_intent_mismatch": true`, `"has_intent_mismatch": false`),
			old: map[string]string{
				"sagemaker_notebook_exposure": "resolved", "ec2_to_rds_lateral": "resolved", "efs_phi_exposure_path": "resolved",
				"eol_database_phi_exposure": "resolved", "cloudflare_production_misconfiguration": "resolved", "unsigned_production_image": "resolved",
				"lambda_shadow_admin": "resolved", "sagemaker_notebook_to_production": "resolved", "shadow_admin_by_accumulation": "resolved",
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			now := apply(t, tc.now)
			if tc.new == nil {
				tc.new = tc.old
			}
			check := func(how string, out []byte, want map[string]string) {
				t.Helper()
				got := chainAnswers(t, out)
				for chain, list := range want {
					if !strings.HasPrefix(got[chain], list) {
						t.Errorf("%s: %s is %q, want %q", how, chain, got[chain], list)
					}
				}
				for was, is := range renamed {
					if want[was] != "" {
						continue
					}
					if got[is] != "unchanged" || got[was] != "" {
						t.Errorf("%s: %s is %q and %s is %q, want only the new one, unchanged", how, was, got[was], is, got[is])
					}
				}
				for chain, list := range got {
					if list == "new" {
						t.Errorf("%s: %s counts as new", how, chain)
					}
				}
			}
			out, _ := runStave(t, "diff", filepath.Join(dir, "evaluation.json"), now)
			check("diff, old file", out, tc.old)
			out, _ = runStave(t, "ci", "baseline", "check", "--in", now, "--baseline", filepath.Join(dir, "baseline.json"))
			check("baseline check, old file", out, tc.old)
			out, _ = runStave(t, "diff", withRules, now)
			check("diff, new file", out, tc.new)
			check("baseline check, new file", baselineCheck(t, withRules, now), tc.new)

			out, exit := runStave(t, "ci", "gate", "--policy", "fail_on_new_violation", "--in", now, "--baseline", filepath.Join(dir, "baseline.json"))
			if exit == 3 {
				t.Errorf("the gate counts a renamed chain as new:\n%s", out)
			}
		})
	}

	t.Run("rule unchanged and its required control fixed", func(t *testing.T) {
		t.Parallel()
		before, now := apply(t, snapshot), apply(t, edit(`"deny_root_access": false`, `"deny_root_access": true`))
		out, _ := runStave(t, "diff", before, now)
		for how, out := range map[string][]byte{"diff": out, "baseline check": baselineCheck(t, before, now)} {
			if got := chainAnswers(t, out)["efs_root_access_not_denied"]; got != "resolved" {
				t.Errorf("%s: %q, want resolved", how, got)
			}
		}
	})
}
