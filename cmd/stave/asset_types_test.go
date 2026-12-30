package main

import (
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// applyAssets evaluates assets (JSON objects) with the built-in catalog and
// returns, per asset ID, the controls that fail and those that are undecided.
func applyAssets(t *testing.T, assets ...string) (failed, undecided map[string][]string) {
	t.Helper()
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "a.json"), []byte(
		`{"schema_version":"obs.v0.1","captured_at":"2026-01-02T00:00:00Z","source":"deployed","assets":[`+strings.Join(assets, ",")+`]}`))
	out, exit := runStave(t, "apply", "--format", "json", "--include-atomic", "--observations", dir,
		"--max-unsafe", "1h", "--eval-time", "2026-01-10T00:00:00Z")
	type entry struct {
		ControlID string `json:"control_id"`
		AssetID   string `json:"asset_id"`
	}
	var doc struct {
		Findings      []entry `json:"findings"`
		Indeterminate []entry `json:"indeterminate"`
	}
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatalf("exit %d: %v\n%s", exit, err, out)
	}
	byAsset := func(es []entry) map[string][]string {
		m := map[string][]string{}
		for _, e := range es {
			m[e.AssetID] = append(m[e.AssetID], e.ControlID)
		}
		for _, ids := range m {
			slices.Sort(ids)
		}
		return m
	}
	return byAsset(doc.Findings), byAsset(doc.Indeterminate)
}

// These controls once listed the type of another resource (an EventBridge rule,
// a hosted zone), so the resource they describe was never evaluated.
func TestControlsApplyToTheResourceTheyDescribe(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("runs the stave binary")
	}
	cases := []struct{ control, assetType, properties string }{
		{"CTL.EVENTBRIDGE.BUS.PUBLIC.001", "aws_eventbridge_bus", `{"governance":{"kind":"eventbridge_bus","events":{"bus_policy_public":true}}}`},
		{"CTL.EVENTBRIDGE.BUS.CROSSACCOUNT.001", "aws_eventbridge_bus", `{"governance":{"kind":"eventbridge_bus","events":{"bus_cross_account_unrestricted":true}}}`},
		{"CTL.EVENTBRIDGE.SCHEMA.PUBLIC.001", "aws_eventbridge_schema_registry", `{"governance":{"kind":"eventbridge_schema_registry","events":{"registry_public":true}}}`},
		{"CTL.EVENTBRIDGE.REPLICATION.001", "aws_eventbridge_global_endpoint", `{"governance":{"kind":"eventbridge_global_endpoint","events":{"replication_enabled":false}}}`},
		{"CTL.ROUTE53.TRANSFER.001", "aws_route53_domain", `{"network":{"kind":"route53_domain","domain":{"transfer_lock_enabled":false}}}`},
		{"CTL.ROUTE53.DOMAIN.AUTORENEW.001", "aws_route53_domain", `{"network":{"kind":"route53_domain","domain":{"auto_renew_enabled":false}}}`},
		{"CTL.ROUTE53.PRIVACY.001", "aws_route53_domain", `{"network":{"kind":"route53_domain","domain":{"privacy_protection_enabled":false}}}`},
		// These listed a second name for the same resource.
		{"CTL.CONFIG.ORG.NORULES.001", "aws_config_organization", `{"compliance":{"kind":"config_organization","config":{"is_org_account":true,"has_org_rules":false}}}`},
		{"CTL.INSPECTOR.DELIVERY.HEALTH.001", "aws_inspector2_config", `{"detection":{"kind":"inspector","inspector":{"scan_delivering":false}}}`},
		{"CTL.GLOBALACCELERATOR.EXISTS.001", "aws_globalaccelerator_accelerator", `{"network":{"kind":"accelerator","global_accelerator":{"exists":true,"approved":false}}}`},
		{"CTL.COGNITO.GHOST.RESOURCESRV.001", "aws_cognito_app_client", `{"identity":{"kind":"cognito_app_client","cognito":{"has_ghost_resource_server":true}}}`},
	}
	var assets []string
	for _, c := range cases {
		assets = append(assets, `{"id":"`+c.control+`","type":"`+c.assetType+`","vendor":"aws","properties":`+c.properties+`}`)
	}
	for _, typ := range []string{"aws_elb", "aws_securityhub_hub"} {
		assets = append(assets, `{"id":"`+typ+`","type":"`+typ+`","vendor":"aws","properties":{}}`)
	}
	failed, _ := applyAssets(t, assets...)
	for typ, id := range map[string]string{"aws_elb": "CTL.ELB.INCOMPLETE.001", "aws_securityhub_hub": "CTL.SECURITYHUB.INCOMPLETE.001"} {
		if !slices.Contains(failed[typ], id) {
			t.Errorf("%s: no finding on an empty %s", id, typ)
		}
	}
	for _, c := range cases {
		if !slices.Contains(failed[c.control], c.control) {
			t.Errorf("%s: no finding on an unsafe %s", c.control, c.assetType)
		}
	}
}

// A DNS record may be typed as a record or as its hosted zone. Both reach every
// control that requires the kind route53_record.
func TestRecordsReachTheirControlsUnderBothTypes(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("runs the stave binary")
	}
	const dns = `"network":{"kind":"route53_record","dns":{"has_dangling_ip":true,"has_dangling_eip":true,"has_lame_delegation":true}}`
	var assets []string
	for _, typ := range []string{"aws_route53_record", "aws_route53_hosted_zone"} {
		assets = append(assets, `{"id":"`+typ+`","type":"`+typ+`","vendor":"aws","properties":{`+dns+`}}`)
	}
	failed, _ := applyAssets(t, assets...)
	record, zone := failed["aws_route53_record"], failed["aws_route53_hosted_zone"]
	for typ, ids := range failed {
		if !slices.Contains(ids, "CTL.ROUTE53.DANGLING.001") {
			t.Errorf("%s: no CTL.ROUTE53.DANGLING.001 in %v", typ, ids)
		}
	}
	if len(record) == 0 {
		t.Fatal("no finding on a dangling aws_route53_record")
	}
	for _, id := range record {
		if !slices.Contains(zone, id) {
			t.Errorf("%s fails on the record type only", id)
		}
	}
}

// Two type names became one. A single resource must reach the controls that
// listed the old name and those that listed the name that stays.
func TestMergedTypesReachTheControlsOfBothNames(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("runs the stave binary")
	}
	cases := []struct {
		assetType, properties string
		controls              []string // of the old name, then of the name that stays
	}{
		{
			"aws_elb",
			`{"compute":{"kind":"elb","elb":{"has_listeners":false}},"network":{"load_balancer":{"kind":"nlb","listener":{"protocol":"TLS","mutual_tls_enabled":false}}}}`,
			[]string{"CTL.NLB.MTLS.001", "CTL.ELB.ORPHAN.NOLISTENER.001"},
		},
		{
			"aws_inspector2_config",
			`{"governance":{"kind":"inspector_config","scanner":{"enabled":false},"inspector":{"encryption":{"uses_cmk":false}}}}`,
			[]string{"CTL.INSPECTOR.ENCRYPT.CMK.001", "CTL.INSPECTOR.ENABLED.001"},
		},
		{
			"aws_ecs_task_definition",
			`{"container":{"kind":"task_definition","filesystem":{"readonly_root_bypassed_by_mount":true},"task_role":{"has_self_deploy_capability":true},"network":{"nfw_proxy_enabled":true,"proxy_env_configured":false},"launch_type":"EC2","security":{"seccomp_unconfined":true}}}`,
			[]string{"CTL.ECS.SECURITY.ROOTFS.MOUNT.BYPASS.001", "CTL.ECS.TASKROLE.SELFDEPLOY.001", "CTL.ECS.PROXY.BYPASS.001", "CTL.ECS.CONTAINER.SECCOMP.UNCONFINED.001"},
		},
		{
			"aws_macie_config",
			`{"detection":{"kind":"macie","macie":{"discovery_delivering":false}},"governance":{"kind":"macie_config","scanner":{"enabled":false}}}`,
			[]string{"CTL.MACIE.DELIVERY.HEALTH.001", "CTL.MACIE.ENABLED.001"},
		},
	}
	var assets []string
	for _, c := range cases {
		assets = append(assets, `{"id":"`+c.assetType+`","type":"`+c.assetType+`","vendor":"aws","properties":`+c.properties+`}`)
	}
	failed, _ := applyAssets(t, assets...)
	for _, c := range cases {
		for _, id := range c.controls {
			if !slices.Contains(failed[c.assetType], id) {
				t.Errorf("%s: no finding on an unsafe %s", id, c.assetType)
			}
		}
	}
}
