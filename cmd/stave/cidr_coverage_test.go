package main

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// cidrDir has subnets subnet-a and subnet-b, and a security group and a network
// ACL that allow only the CIDR of subnet-a. blockB is subnet-b's "cidr_block"
// with a comma before it, or empty.
func cidrDir(t *testing.T, blockB string) string {
	t.Helper()
	dir := t.TempDir()
	for _, day := range []string{"01", "08"} {
		writeFile(t, filepath.Join(dir, day+".json"), fmt.Appendf(nil, `{"schema_version":"obs.v0.1","captured_at":"2026-01-%sT00:00:00Z","source":"deployed","assets":[
{"id":"subnet-a","type":"aws_vpc_subnet","vendor":"aws","properties":{"network":{"kind":"subnet","subnet_id":"subnet-a","vpc_id":"vpc-1","cidr_block":"10.0.1.0/24"}}},
{"id":"subnet-b","type":"aws_vpc_subnet","vendor":"aws","properties":{"network":{"kind":"subnet","subnet_id":"subnet-b","vpc_id":"vpc-1"%s}}},
{"id":"sg-1","type":"aws_ec2_security_group","vendor":"aws","properties":{"network":{"kind":"security_group","vpc_id":"vpc-1","security_group":{
  "ingress_rules":[{"protocol":"tcp","from_port":443,"to_port":443,"cidr_blocks":["10.0.1.0/24"]}]}}}},
{"id":"acl-1","type":"aws_vpc_network_acl","vendor":"aws","properties":{"network":{"kind":"network_acl","vpc_id":"vpc-1","nacl":{
  "associated_subnet_ids":["subnet-a","subnet-b"],"inbound_rules":[{"rule_number":100,"action":"allow","cidr_block":"10.0.1.0/24"}]}}}}]}`, day, blockB))
	}
	return dir
}

func cidrEval(t *testing.T, dir string, extra ...string) []byte {
	t.Helper()
	out, _ := runStave(t, append([]string{"apply", "--observations", dir, "--max-unsafe", "0s", "--eval-time", "2026-01-08T00:00:00Z",
		"-f", "json", "--include-atomic"}, extra...)...)
	return out
}

// A subnet whose CIDR can't be read must not turn a coverage finding into a pass.
func TestCIDRCoverageWithUnreadSubnet(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("runs the stave binary")
	}
	controls := []string{"CTL.VPC.NACL.CIDR.COVERAGE.001", "CTL.VPC.SG.CIDR.SUBNET.COVERAGE.001"}
	for name, tc := range map[string]struct {
		blockB, list string
		missing      []string
	}{
		"read":      {`,"cidr_block":"10.0.2.0/24"`, "findings", nil},
		"missing":   {"", "indeterminate", []string{"network.cidr_block of subnet-b"}},
		"malformed": {`,"cidr_block":"10.0.2"`, "indeterminate", []string{"network.cidr_block (not a CIDR) of subnet-b"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var report map[string]json.RawMessage
			if err := json.Unmarshal(cidrEval(t, cidrDir(t, tc.blockB)), &report); err != nil {
				t.Fatal(err)
			}
			var list []struct {
				ControlID     string   `json:"control_id"`
				MissingFields []string `json:"missing_fields"`
			}
			if err := json.Unmarshal(report[tc.list], &list); err != nil {
				t.Fatal(err)
			}
			for _, id := range controls {
				found := false
				for _, f := range list {
					if f.ControlID == id {
						found = true
						if !slices.Equal(f.MissingFields, tc.missing) {
							t.Errorf("%s: missing_fields %q, want %q", id, f.MissingFields, tc.missing)
						}
					}
				}
				if !found {
					t.Errorf("%s isn't in %s", id, tc.list)
				}
			}
		})
	}
}

// The name of unread data can hold the ID of another asset. --sanitize masks it.
func TestUnreadDataIsSanitized(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("runs the stave binary")
	}
	before, after := cidrDir(t, `,"cidr_block":"10.0.2.0/24"`), cidrDir(t, "")
	dir := t.TempDir()
	save := func(name string, out []byte) string {
		path := filepath.Join(dir, name)
		writeFile(t, path, out)
		return path
	}
	wasFile, nowFile := save("was.json", cidrEval(t, before)), save("now.json", cidrEval(t, after))
	base := filepath.Join(dir, "base.json")
	runStave(t, "ci", "baseline", "save", "--in", wasFile, "--out", base)
	// Only this control: diagnose names the first undecided check.
	controls := t.TempDir()
	const sgControl = "CTL.VPC.SG.CIDR.SUBNET.COVERAGE.001.yaml"
	writeFile(t, filepath.Join(controls, sgControl), []byte(readFile(t, "../../internal/controls/vpc/sg/"+sgControl)))
	at := []string{"--controls", controls, "--max-unsafe", "0s", "--eval-time", "2026-01-08T00:00:00Z"}
	for name, args := range map[string][]string{
		"apply json":     append([]string{"apply", "--observations", after, "-f", "json", "--include-atomic"}, at...),
		"apply text":     append([]string{"apply", "--observations", after, "--indeterminate-only"}, at...),
		"apply sarif":    append([]string{"apply", "--observations", after, "-f", "sarif"}, at...),
		"diagnose":       append([]string{"diagnose", "--observations", after}, at...),
		"diff folders":   append([]string{"diff", before, after}, at...),
		"diff files":     {"diff", wasFile, nowFile, "-f", "json"},
		"baseline check": {"ci", "baseline", "check", "--in", nowFile, "--baseline", base},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			plain, _ := runStave(t, args...)
			out, _ := runStave(t, append([]string{"--sanitize"}, args...)...)
			if !strings.Contains(string(plain), "network.cidr_block") {
				t.Errorf("without --sanitize, the output doesn't name what is missing:\n%s", plain)
			}
			if !strings.Contains(string(out), "network.cidr_block") || strings.Contains(string(out), "subnet-b") {
				t.Errorf("with --sanitize, want the field without subnet-b:\n%s", out)
			}
		})
	}
}
