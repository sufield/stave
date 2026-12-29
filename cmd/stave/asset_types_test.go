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
	}
	var assets []string
	for _, c := range cases {
		assets = append(assets, `{"id":"`+c.control+`","type":"`+c.assetType+`","vendor":"aws","properties":`+c.properties+`}`)
	}
	failed, _ := applyAssets(t, assets...)
	for _, c := range cases {
		if !slices.Contains(failed[c.control], c.control) {
			t.Errorf("%s: no finding on an unsafe %s", c.control, c.assetType)
		}
	}
}

// Collectors spell these types both ways, so both must reach the same controls.
func TestBothSpellingsReachTheSameControls(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("runs the stave binary")
	}
	pairs := []struct {
		a, b string
		want int // undecided controls; 0: only that both agree
	}{
		{"aws_efs_file_system", "aws_efs_filesystem", 18},
		{"aws_fsx_file_system", "aws_fsx_filesystem", 0},
		{"aws_elasticbeanstalk_environment", "aws_elastic_beanstalk_environment", 0},
		{"aws_verifiedpermissions_policystore", "aws_verifiedpermissions_policy_store", 0},
	}
	var assets []string
	for _, p := range pairs {
		for _, typ := range []string{p.a, p.b} {
			assets = append(assets, `{"id":"`+typ+`","type":"`+typ+`","vendor":"aws","properties":{}}`)
		}
	}
	_, undecided := applyAssets(t, assets...)
	for _, p := range pairs {
		a, b := undecided[p.a], undecided[p.b]
		if len(a) == 0 || !slices.Equal(a, b) {
			t.Errorf("%s: %v\n%s: %v", p.a, a, p.b, b)
		}
		if p.want != 0 && len(a) != p.want {
			t.Errorf("%s: %d undecided controls, want %d: %v", p.a, len(a), p.want, a)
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
