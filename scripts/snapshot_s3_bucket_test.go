package scripts_test

import (
	"bytes"
	"context"
	"encoding/json"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/sufield/stave/pkg/stave"
)

// fakeAWS answers `aws SERVICE CALL ...` from the files in $REPLIES: a .json
// file is a reply, an .err file is an AWS error. It refuses other calls.
const fakeAWS = `#!/bin/sh
f="$REPLIES/$1-$2"
echo "$1 $2" >> "$REPLIES/calls"
if [ -f "$f.json" ]; then cat "$f.json"; exit 0; fi
if [ -f "$f.err" ]; then cat "$f.err" >&2; exit 254; fi
echo "no saved reply for: $*" >&2; exit 252
`

const (
	policy       = "s3api-get-bucket-policy"
	policyStatus = "s3api-get-bucket-policy-status"
	acl          = "s3api-get-bucket-acl"
	bucketPAB    = "s3api-get-public-access-block"
	accountPAB   = "s3control-get-public-access-block"
	encryption   = "s3api-get-bucket-encryption"
	ownership    = "s3api-get-bucket-ownership-controls"
	versioning   = "s3api-get-bucket-versioning"
	logging      = "s3api-get-bucket-logging"
	tagging      = "s3api-get-bucket-tagging"
)

var allCalls = []string{policy, policyStatus, acl, bucketPAB, accountPAB, encryption, ownership, versioning, logging, tagging}

const denied = "\nAn error occurred (AccessDenied) when calling the operation: Access Denied\n"

type result struct {
	fields  map[string]any // storage fields by path, such as access.public_read
	output  string
	verdict func(control string) string
}

// snapshot runs the script on the saved replies in dir. change replaces
// replies: a value that starts with { is a reply, any other is an error.
func snapshot(t *testing.T, dir string, change map[string]string) (result, error) {
	t.Helper()
	if _, err := exec.LookPath("jq"); err != nil {
		t.Skip("jq is not installed")
	}
	script, err := filepath.Abs("snapshot-s3-bucket.sh")
	if err != nil {
		t.Fatal(err)
	}
	tmp := t.TempDir()
	replies := filepath.Join(tmp, "replies")
	if err := os.CopyFS(replies, os.DirFS(filepath.Join("testdata/s3-replies", dir))); err != nil {
		t.Fatal(err)
	}
	for call, reply := range change {
		os.Remove(filepath.Join(replies, call+".json"))
		os.Remove(filepath.Join(replies, call+".err"))
		ext := ".err"
		if strings.HasPrefix(reply, "{") {
			ext = ".json"
		}
		write(t, filepath.Join(replies, call+ext), reply, 0o600)
	}
	write(t, filepath.Join(tmp, "bin", "aws"), fakeAWS, 0o700)

	cmd := exec.Command("bash", script, "my-bucket")
	cmd.Dir = tmp
	cmd.Env = append(os.Environ(), "PATH="+filepath.Join(tmp, "bin")+":"+os.Getenv("PATH"), "REPLIES="+replies)
	out, runErr := cmd.CombinedOutput()
	res := result{output: string(out)}
	raw, err := os.ReadFile(filepath.Join(tmp, "my-snapshot", "my-bucket.json"))
	if err != nil {
		return res, runErr
	}

	var obs struct {
		Assets []struct {
			Properties struct {
				Storage map[string]any `json:"storage"`
			} `json:"properties"`
		} `json:"assets"`
	}
	if err := json.Unmarshal(raw, &obs); err != nil {
		t.Fatalf("%v\n%s", err, raw)
	}
	res.fields = map[string]any{}
	flatten("", obs.Assets[0].Properties.Storage, res.fields)

	res.verdict = func(control string) string {
		a, err := stave.Apply(context.Background(), stave.Config{Snapshot: bytes.NewReader(raw)})
		if err != nil {
			t.Fatalf("stave.Apply: %v\n%s", err, raw)
		}
		for i := range a.Findings {
			if string(a.Findings[i].ControlID) == control {
				return "VIOLATION"
			}
		}
		for i := range a.Indeterminate {
			if string(a.Indeterminate[i].ControlID) == control {
				return "UNDECIDED"
			}
		}
		return "PASS"
	}
	return res, runErr
}

func write(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
}

func flatten(prefix string, v map[string]any, out map[string]any) {
	for k, e := range v {
		if m, ok := e.(map[string]any); ok && len(m) > 0 {
			flatten(prefix+k+".", m, out)
		} else {
			out[prefix+k] = e
			if ok {
				out[prefix+k] = "{}" // collected, and empty
			}
		}
	}
}

func mustSnapshot(t *testing.T, dir string, change map[string]string) result {
	t.Helper()
	res, err := snapshot(t, dir, change)
	if err != nil || res.fields == nil {
		t.Fatalf("the script failed: %v\n%s", err, res.output)
	}
	return res
}

func TestSnapshotS3Bucket(t *testing.T) {
	pab := "controls.public_access_block."
	public := map[string]any{
		"kind": "bucket", "name": "my-bucket",
		"access.public_read": true, "access.public_list": true,
		pab + "block_public_acls": false, pab + "ignore_public_acls": false,
		pab + "block_public_policy": false, pab + "restrict_public_buckets": false,
		"controls.public_access_fully_blocked": false, "controls.account_public_access_fully_blocked": false,
		"encryption.at_rest_enabled": false, "versioning.enabled": false, "logging.enabled": false,
		// AWS has neither: without a setting, ACLs work and the uploader owns the object.
		"object_ownership.rule": "ObjectWriter", "tags": "{}",
	}
	private := map[string]any{
		"kind": "bucket", "name": "my-bucket",
		"access.public_read": false, "access.public_list": false,
		pab + "block_public_acls": true, pab + "ignore_public_acls": true,
		pab + "block_public_policy": true, pab + "restrict_public_buckets": true,
		"controls.public_access_fully_blocked": true, "controls.account_public_access_fully_blocked": false,
		"encryption.at_rest_enabled": true, "encryption.algorithm": "AES256",
		"object_ownership.rule": "BucketOwnerEnforced",
		"versioning.enabled":    true, "logging.enabled": true,
		"tags.data-classification": "internal",
	}
	for _, tc := range []struct {
		dir, verdict string
		want         map[string]any
	}{{"public", "VIOLATION", public}, {"private", "PASS", private}} {
		t.Run(tc.dir, func(t *testing.T) {
			res := mustSnapshot(t, tc.dir, nil)
			if !maps.Equal(res.fields, tc.want) {
				t.Errorf("fields:\n got %v\nwant %v", res.fields, tc.want)
			}
			if got := res.verdict("CTL.S3.PUBLIC.001"); got != tc.verdict {
				t.Errorf("CTL.S3.PUBLIC.001: %s, want %s", got, tc.verdict)
			}
			if strings.Contains(res.output, "Left out") {
				t.Errorf("nothing failed, but the script says:\n%s", res.output)
			}
		})
	}
}

// A failed call leaves out exactly the fields that need it, and says so.
func TestSnapshotS3BucketFailedCalls(t *testing.T) {
	access := []string{"access.public_list", "access.public_read"}
	flags := []string{
		"controls.public_access_block.block_public_acls", "controls.public_access_block.block_public_policy",
		"controls.public_access_block.ignore_public_acls", "controls.public_access_block.restrict_public_buckets",
	}
	for _, tc := range []struct {
		call string
		left []string
	}{
		{policy, access},
		{policyStatus, nil}, // read only for policies with conditions
		{acl, nil},          // the policy alone makes this bucket public
		{bucketPAB, slices.Concat(access, flags, []string{"controls.public_access_fully_blocked"})},
		{accountPAB, slices.Concat(access, []string{"controls.account_public_access_fully_blocked", "controls.public_access_fully_blocked"})},
		{encryption, []string{"encryption.at_rest_enabled"}},
		{versioning, []string{"versioning.enabled"}},
		{logging, []string{"logging.enabled"}},
		{ownership, []string{"object_ownership.rule"}},
		{tagging, []string{"tags"}},
	} {
		for name, failure := range map[string]string{"AccessDenied": denied, "other": "\nCould not connect to the endpoint URL\n"} {
			t.Run(tc.call+"/"+name, func(t *testing.T) {
				before := mustSnapshot(t, "public", nil).fields
				res := mustSnapshot(t, "public", map[string]string{tc.call: failure})
				var left []string
				for f, v := range before {
					got, ok := res.fields[f]
					if !ok {
						left = append(left, f)
					} else if got != v {
						t.Errorf("%s changed from %v to %v", f, v, got)
					}
				}
				slices.Sort(left)
				slices.Sort(tc.left)
				if !slices.Equal(left, tc.left) {
					t.Errorf("left out %v, want %v", left, tc.left)
				}
				if !strings.Contains(res.output, "Not read: ") {
					t.Errorf("no line about the failed call:\n%s", res.output)
				}
				for _, f := range tc.left {
					if !strings.Contains(res.output, "storage."+f) {
						t.Errorf("the output doesn't name %s:\n%s", f, res.output)
					}
				}
			})
		}
	}
	for call, want := range map[string]struct{ field, control string }{
		ownership: {"storage.object_ownership.rule", "CTL.S3.OWNERSHIP.001"},
		tagging:   {"storage.tags", "CTL.S3.GOVERNANCE.001"},
	} {
		res := mustSnapshot(t, "private", map[string]string{call: denied})
		if !strings.Contains(res.output, want.field) {
			t.Errorf("%s: the output must name %s:\n%s", call, want.field, res.output)
		}
		if got := res.verdict(want.control); got != "UNDECIDED" {
			t.Errorf("%s refused: %s is %s, want UNDECIDED", call, want.control, got)
		}
		// AWS says that nothing is set: ACLs are on, and there are no tags.
		if got := mustSnapshot(t, "public", nil).verdict(want.control); got != "VIOLATION" {
			t.Errorf("%s not configured: %s is %s, want VIOLATION", call, want.control, got)
		}
	}
	if got := mustSnapshot(t, "public", map[string]string{policy: denied}).verdict("CTL.S3.PUBLIC.001"); got != "UNDECIDED" {
		t.Errorf("AccessDenied on the policy: CTL.S3.PUBLIC.001 is %s, want UNDECIDED", got)
	}
}

func TestSnapshotS3BucketAccess(t *testing.T) {
	statements := func(s string) string {
		raw, err := json.Marshal(map[string]string{"Policy": `{"Statement":[` + s + `]}`})
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	allow := func(rest string) string { return `{"Effect":"Allow","Principal":"*",` + rest + `}` }
	const (
		read      = `"Action":"s3:GetObject","Resource":"arn:aws:s3:::my-bucket/*"`
		notPublic = `{"PolicyStatus":{"IsPublic":false}}`
		allOn     = `{"PublicAccessBlockConfiguration":{"BlockPublicAcls":true,"IgnorePublicAcls":true,"BlockPublicPolicy":true,"RestrictPublicBuckets":true}}`
		aclPublic = `{"Grants":[{"Grantee":{"Type":"Group","URI":"http://acs.amazonaws.com/groups/global/AllUsers"},"Permission":"READ"}]}`
		noPolicy  = "An error occurred (NoSuchBucketPolicy) when calling the GetBucketPolicy operation: none"
	)
	for _, tc := range []struct {
		name       string
		change     map[string]string
		read, list any // nil: left out
	}{
		{"block at bucket level", map[string]string{bucketPAB: allOn}, false, false},
		{"block at account level", map[string]string{accountPAB: allOn}, false, false},
		{"block at account level, bucket level denied", map[string]string{accountPAB: allOn, bucketPAB: denied}, false, false},
		{"blocked, policy denied", map[string]string{accountPAB: allOn, policy: denied}, false, false},
		{"only new policies are blocked", map[string]string{bucketPAB: strings.Replace(allOn, `"RestrictPublicBuckets":true`, `"RestrictPublicBuckets":false`, 1)}, true, true},
		{"read only", map[string]string{policy: statements(allow(read))}, true, false},
		{"list only", map[string]string{policy: statements(allow(`"Action":"s3:List*","Resource":"arn:aws:s3:::my-bucket"`))}, false, true},
		{"all actions, one statement object", map[string]string{policy: `{"Policy":"{\"Statement\":{\"Effect\":\"Allow\",\"Principal\":{\"AWS\":[\"*\"]},\"Action\":\"*\",\"Resource\":\"*\"}}"}`}, true, true},
		{"one prefix", map[string]string{policy: statements(allow(`"Action":"S3:getobject","Resource":"arn:aws:s3:::my-bucket/public/*"`))}, true, false},
		{"write only", map[string]string{policy: statements(allow(`"Action":"s3:PutObject","Resource":"arn:aws:s3:::my-bucket/*"`))}, false, false},
		{"another account", map[string]string{policy: statements(`{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::444455556666:root"},` + read + `}`)}, false, false},
		{"restricting condition", map[string]string{policy: statements(allow(read + `,"Condition":{"StringEquals":{"aws:SourceVpce":"vpce-1"}}`)), policyStatus: notPublic}, false, false},
		{"condition that AWS calls public", map[string]string{policy: statements(allow(read + `,"Condition":{"IpAddress":{"aws:SourceIp":"0.0.0.0/0"}}`))}, nil, false},
		{"condition, status denied", map[string]string{policy: statements(allow(read + `,"Condition":{"StringEquals":{"aws:SourceVpce":"vpce-1"}}`)), policyStatus: denied}, nil, false},
		{"a Deny that may apply", map[string]string{policy: statements(allow(read) + `,{"Effect":"Deny","Principal":"*","Action":"s3:GetObject","Resource":"*","Condition":{"NotIpAddress":{"aws:SourceIp":"10.0.0.0/8"}}}`)}, nil, false},
		{"a Deny on writes", map[string]string{policy: statements(allow(read) + `,{"Effect":"Deny","Principal":"*","Action":"s3:DeleteBucket","Resource":"*"}`)}, true, false},
		{"NotAction", map[string]string{policy: statements(allow(`"NotAction":"s3:PutObject","Resource":"*"`))}, nil, nil},
		{"public ACL", map[string]string{policy: noPolicy, acl: aclPublic}, true, true},
		{"public ACL, ignored", map[string]string{policy: noPolicy, acl: aclPublic, bucketPAB: allOn}, false, false},
		{"no policy, ACL denied", map[string]string{policy: noPolicy, acl: denied}, nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := mustSnapshot(t, "public", tc.change)
			if r, l := res.fields["access.public_read"], res.fields["access.public_list"]; r != tc.read || l != tc.list {
				t.Errorf("read %v, list %v; want %v, %v\n%s", r, l, tc.read, tc.list, res.output)
			}
		})
	}
}

func TestSnapshotS3BucketStops(t *testing.T) {
	everythingDenied := map[string]string{}
	for _, c := range allCalls {
		everythingDenied[c] = denied
	}
	noBucket := map[string]string{policy: "An error occurred (NoSuchBucket) when calling the GetBucketPolicy operation: none"}
	noCredentials := map[string]string{"sts-get-caller-identity": "Unable to locate credentials"}
	for name, change := range map[string]map[string]string{"nothing readable": everythingDenied, "no bucket": noBucket, "no credentials": noCredentials} {
		res, err := snapshot(t, "public", change)
		if err == nil || res.fields != nil || res.output == "" {
			t.Errorf("%s: want an error and no snapshot, got err %v, fields %v\n%s", name, err, res.fields, res.output)
		}
	}
}
