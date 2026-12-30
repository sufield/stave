package stave_test

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sufield/stave/pkg/stave"
)

// chainResult is what one run says about one chain.
type chainResult struct {
	fired, unchecked bool
	missing          []string // fields of the unchecked entry
	markers          []string // marker_findings
	findings         []string // findings and indeterminate, whatever the chain
}

// chainControls copies the built-in controls of one built-in chain to a folder.
// Loading the whole catalog would take seconds per case.
func chainControls(t *testing.T, chain string) string {
	t.Helper()
	def, err := os.ReadFile(filepath.Join("../../internal/chains", chain+".yaml"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for _, m := range regexp.MustCompile(`(?m)^  - (CTL\.\S+)`).FindAllSubmatch(def, -1) {
		name := string(m[1]) + ".yaml"
		var paths []string
		for _, depth := range []string{"*/", "*/*/"} { // folders below controls
			found, err := filepath.Glob("../../internal/controls/" + depth + name)
			if err != nil {
				t.Fatal(err)
			}
			paths = append(paths, found...)
		}
		paths = slices.DeleteFunc(paths, func(p string) bool { return strings.Contains(p, "_triage") })
		if len(paths) != 1 {
			t.Fatalf("%s: found %v", name, paths)
		}
		data, err := os.ReadFile(paths[0])
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// runChain evaluates assets with the controls of one chain and every chain.
func runChain(t *testing.T, chain, assets string) chainResult {
	t.Helper()
	t.Setenv("STAVE_DISABLE_ASSESSMENT_CACHE", "1")
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.json"), []byte(`{"schema_version":"obs.v0.1","captured_at":"2026-01-01T00:00:00Z","source":"deployed","assets":[`+assets+`]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	raw, err := stave.ApplyJSON(t.Context(), stave.Config{SnapshotsDir: dir, ControlsDir: chainControls(t, chain), EvalTime: time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)})
	if err != nil {
		t.Fatal(err)
	}
	type finding struct {
		ControlID string `json:"control_id"`
	}
	var out struct {
		Findings      []finding        `json:"findings"`
		Indeterminate []finding        `json:"indeterminate"`
		Markers       []finding        `json:"marker_findings"`
		Chains        []uncheckedChain `json:"chain_findings"`
		Unchecked     []uncheckedChain `json:"unchecked_chains"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	var r chainResult
	for _, c := range out.Chains {
		r.fired = r.fired || c.Chain == chain
	}
	for _, c := range out.Unchecked {
		if c.Chain == chain {
			r.unchecked, r.missing = true, c.MissingFields
		}
	}
	for _, f := range out.Markers {
		r.markers = append(r.markers, f.ControlID)
	}
	for _, f := range slices.Concat(out.Findings, out.Indeterminate) {
		r.findings = append(r.findings, f.ControlID)
	}
	return r
}

// A marker whose field is missing is undecided: it is not listed as a fact,
// and a chain that needs it does not fire but is listed as not fully checked.
func TestMarkerWithMissingFieldIsUndecided(t *testing.T) {
	bucket := func(more string) string {
		return `{"id":"arn:aws:s3:::box","type":"aws_s3_bucket","vendor":"aws","properties":{"storage":{"kind":"bucket"` + more + `}}}`
	}
	kb := func(kind string) string {
		return `{"id":"kb","type":"aws_bedrock_knowledge_base","vendor":"aws","properties":{"ai":{` + kind + `"knowledge_base":{"target_bucket_arn":"arn:aws:s3:::box"}}}}`
	}
	const phi = `,"tags":{"data-classification":"phi"}`
	const pool = `{"id":"pool","type":"aws_cognito_identity_pool","vendor":"aws","properties":{"identity":{"kind":"cognito_identity_pool","access":{"allow_unauthenticated":true},"cognito":{"unauth_role_has_s3":true,"target_bucket_arn":"arn:aws:s3:::box"}}}}`
	const notebook = `{"id":"nb","type":"aws_sagemaker_notebook_instance","vendor":"aws","properties":{"compute":{"kind":"sagemaker_notebook","identity":{"execution_role":{"has_assume_role_unscoped":true,"assumable_role_arn":"arn:aws:iam::111122223333:role/prod"}}}}}`
	role := func(tags string) string {
		return `{"id":"arn:aws:iam::111122223333:role/prod","type":"aws_iam_role","vendor":"aws","properties":{"identity":{"kind":"role","tags":{` + tags + `}}}}`
	}
	lambda := func(tool string) string {
		return `{"id":"fn","type":"aws_lambda_function","vendor":"aws","properties":{"compute":{"kind":"function","bedrock":{"role_reaches_phi_bucket":true` + tool + `}}}}`
	}
	type snapshot = []string
	for _, tc := range []struct {
		chain, marker, field  string
		missing, other, right snapshot
	}{
		{"cognito_unauth_phi_s3", "CTL.S3.MARKER.PHI.001", "storage.tags.data-classification",
			snapshot{pool, bucket(`,"tags":{}`)}, snapshot{pool, bucket(`,"tags":{"data-classification":"internal"}`)}, snapshot{pool, bucket(phi)}},
		{"bedrock_rag_phi_exposure", "CTL.S3.MARKER.PHI.001", "storage.tags.data-classification",
			snapshot{kb(`"kind":"bedrock_knowledge_base",`), bucket(`,"tags":null`)}, snapshot{kb(`"kind":"bedrock_knowledge_base",`), bucket(`,"tags":{"data-classification":"internal"}`)}, snapshot{kb(`"kind":"bedrock_knowledge_base",`), bucket(phi)}},
		{"bedrock_agent_tool_phi_exposure", "CTL.LAMBDA.MARKER.BEDROCK.TOOL.001", "compute.bedrock.is_agent_tool",
			snapshot{lambda("")}, snapshot{lambda(`,"is_agent_tool":false`)}, snapshot{lambda(`,"is_agent_tool":true`)}},
		{"sagemaker_notebook_production_escape", "CTL.IAM.MARKER.PRODUCTION.001", "identity.tags.environment",
			snapshot{notebook, role("")}, snapshot{notebook, role(`"environment":"dev"`)}, snapshot{notebook, role(`"environment":"production"`)}},
		{"intent_expiry_unclassified_ai_datasource", "CTL.BEDROCK.KB.MARKER.INDEXES.001", "ai.kind",
			snapshot{kb(""), bucket(`,"classification":{"is_unclassified":true}`)}, snapshot{kb(`"kind":"other",`), bucket(`,"classification":{"is_unclassified":true}`)}, snapshot{kb(`"kind":"bedrock_knowledge_base",`), bucket(`,"classification":{"is_unclassified":true}`)}},
	} {
		for _, c := range []struct {
			name             string
			assets           snapshot
			fired, unchecked bool
		}{
			{"missing", tc.missing, false, true},
			// A kind that isn't in the list of types counts as missing.
			{"another value", tc.other, false, strings.HasSuffix(tc.field, ".kind")},
			{"right value", tc.right, true, false},
		} {
			t.Run(tc.chain+"/"+c.name, func(t *testing.T) {
				r := runChain(t, tc.chain, strings.Join(c.assets, ","))
				if r.fired != c.fired || r.unchecked != c.unchecked {
					t.Errorf("fired %v, unchecked %v; want %v, %v", r.fired, r.unchecked, c.fired, c.unchecked)
				}
				if c.unchecked && fmt.Sprint(r.missing) != fmt.Sprint([]string{tc.field}) {
					t.Errorf("missing fields %v, want %s", r.missing, tc.field)
				}
				if got := slices.Contains(r.markers, tc.marker); got != c.fired {
					t.Errorf("%s in marker_findings: %v, want %v", tc.marker, got, c.fired)
				}
				if slices.Contains(r.findings, tc.marker) {
					t.Errorf("%s is listed as a finding or a gap", tc.marker)
				}
			})
		}
	}
}

// The chain claims that classified data is unprotected, so it needs the tag of
// this bucket: without it, two storage findings are not that claim.
func TestClassifiedDataUnprotectedStorage(t *testing.T) {
	const chain = "classified_data_unprotected_storage"
	bucket := func(tags string, public, encrypted, logged bool) string {
		return fmt.Sprintf(`{"id":"arn:aws:s3:::box","type":"aws_s3_bucket","vendor":"aws","properties":{"storage":{"kind":"bucket"%s,"access":{"public_read":%t},"encryption":{"at_rest_enabled":%t},"logging":{"enabled":%t}}}}`,
			tags, public, encrypted, logged)
	}
	class := func(v string) string { return `,"tags":{"data-classification":"` + v + `"}` }
	type tcase struct {
		name, assets     string
		fired, unchecked bool
	}
	cases := []tcase{
		{"no tag, public, encrypted", bucket(`,"tags":{}`, true, true, true), false, true},
		{"no tag, public, not encrypted", bucket(`,"tags":{}`, true, false, true), false, true},
		{"no tag, private, not encrypted, not logged", bucket(`,"tags":{}`, false, false, false), false, true},
		{"tags not collected", bucket("", true, true, true), false, true},
		{"tags could not be read", bucket(`,"tags":null`, true, true, true), false, true},
		{"no tag, protected", bucket(`,"tags":{}`, false, true, true), false, false},
		{"internal, public, not encrypted", bucket(class("internal"), true, false, false), false, false},
		{"classified, protected", bucket(class("pii"), false, true, true), false, false},
		{"classified, only public", bucket(class("pii"), true, true, true), true, false},
		{"classified, only not encrypted", bucket(class("pii"), false, false, true), true, false},
		{"classified, only not logged", bucket(class("pii"), false, true, false), true, false},
	}
	for _, v := range []string{"confidential", "restricted", "pii", "phi", "pci"} {
		cases = append(cases, tcase{v + ", public", bucket(class(v), true, true, true), true, false})
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := runChain(t, chain, c.assets)
			if r.fired != c.fired || r.unchecked != c.unchecked {
				t.Errorf("fired %v, unchecked %v; want %v, %v", r.fired, r.unchecked, c.fired, c.unchecked)
			}
			if c.unchecked && fmt.Sprint(r.missing) != "[storage.tags.data-classification]" {
				t.Errorf("missing fields %v, want the tag", r.missing)
			}
			if slices.Contains(r.findings, "CTL.S3.MARKER.CLASSIFIED.001") {
				t.Error("the marker is listed as a finding or a gap")
			}
		})
	}
}

// Built-in chains with scope_field. A production role is found by its own
// ARN, so it lacks nothing; a notebook without the ARN does. A database without
// vpc_id does too.
func TestBuiltinChainsWithoutTheirLink(t *testing.T) {
	notebook := func(link string) string {
		return `{"id":"nb","type":"aws_sagemaker_notebook_instance","vendor":"aws","properties":{"compute":{"kind":"sagemaker_notebook","identity":{"execution_role":{"has_assume_role_unscoped":true` + link + `}}}}}`
	}
	const role = `{"id":"arn:aws:iam::111122223333:role/prod","type":"aws_iam_role","vendor":"aws","properties":{"identity":{"kind":"role","tags":{"environment":"production"}}}}`
	const group = `{"id":"sg","type":"aws_ec2_security_group","vendor":"aws","properties":{"network":{"kind":"security_group","vpc_id":"vpc-1","egress":{"unrestricted_all_ports":true}}}}`
	database := func(link string) string {
		return `{"id":"db","type":"aws_rds_instance","vendor":"aws","properties":{"database":{"kind":"rds_instance","network":{"has_broad_sg_ingress":true}},"network":{` + link + `}}}`
	}
	const escape, lateral = "sagemaker_notebook_production_escape", "ec2_to_rds_lateral"

	const ransom, organization = "kms_ransomware_enablement_path", `{"id":"o-one","type":"aws_organization","vendor":"aws","properties":{"identity":{"kind":"organization","scp":{"denies_kms_import_key_material":false,"denies_kms_schedule_key_deletion":true}}}}`
	key := func(link string) string {
		return `{"id":"key","type":"aws_kms_key","vendor":"aws","properties":{` + link + `"cryptography":{"kind":"key","cross_account":{"excessive":true}}}}`
	}
	const bastion = "bastion_bypass_unmonitored"
	const vpc = `{"id":"vpc-1","type":"aws_vpc","vendor":"aws","properties":{"network":{"kind":"vpc","flow_log":{"enabled":true},"bastion":{"identified":true,"egress_unrestricted_internal":true}}}}`
	ssh := func(link string) string {
		return `{"id":"ssh","type":"aws_ec2_security_group","vendor":"aws","properties":{"network":{"kind":"security_group",` + link + `"security_group":{"ssh_from_internal_cidr":true}}}}`
	}
	const broad, anyFunction = "lambda_overprivileged_execution", `{"id":"arn:aws:iam::111122223333:role/a","type":"aws_iam_role","vendor":"aws","properties":{"identity":{"kind":"role","role":{"lambda_scoped":false}}}}`
	function := func(link string) string {
		return `{"id":"fn","type":"aws_lambda_function","vendor":"aws","properties":{"compute":{"kind":"function","execution_role":{` + link + `"is_overprivileged":true,"is_shared":false}}}}`
	}
	for _, tc := range []struct {
		name, chain, assets string
		fired               bool
		missing             string
	}{
		{"role named by its ARN", escape, notebook(`,"assumable_role_arn":"arn:aws:iam::111122223333:role/prod"`) + "," + role, true, "[]"},
		{"another role named", escape, notebook(`,"assumable_role_arn":"arn:aws:iam::111122223333:role/dev"`) + "," + role, false, "[]"},
		{"no role named", escape, notebook("") + "," + role, false, "[compute.identity.execution_role.assumable_role_arn]"},
		{"same VPC", lateral, group + "," + database(`"vpc_id":"vpc-1"`), true, "[]"},
		{"another VPC", lateral, group + "," + database(`"vpc_id":"vpc-2"`), false, "[]"},
		{"no VPC", lateral, group + "," + database(""), false, "[network.vpc_id]"},

		{"key in the organization", ransom, key(`"scp_organization_id":"o-one",`) + "," + organization, true, "[]"},
		{"key in another organization", ransom, key(`"scp_organization_id":"o-two",`) + "," + organization, false, "[]"},
		{"key in the management account", ransom, key("") + "," + organization, false, "[scp_organization_id]"},

		{"bastion in the VPC", bastion, vpc + "," + ssh(`"vpc_id":"vpc-1",`), true, "[]"},
		{"bastion in another VPC", bastion, vpc + "," + ssh(`"vpc_id":"vpc-2",`), false, "[]"},
		{"SSH group without its VPC", bastion, vpc + "," + ssh(""), false, "[network.vpc_id]"},

		{"the function's role", broad, function(`"arn":"arn:aws:iam::111122223333:role/a",`) + "," + anyFunction, true, "[]"},
		{"another function's role", broad, function(`"arn":"arn:aws:iam::111122223333:role/b",`) + "," + anyFunction, false, "[]"},
		{"function without its role", broad, function("") + "," + anyFunction, false, "[compute.execution_role.arn]"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := runChain(t, tc.chain, tc.assets)
			if got.fired != tc.fired || got.unchecked == (tc.missing == "[]") || fmt.Sprint(got.missing) != tc.missing {
				t.Errorf("fired %v, unchecked %v, missing %v; want fired %v, missing %s", got.fired, got.unchecked, got.missing, tc.fired, tc.missing)
			}
		})
	}
}
