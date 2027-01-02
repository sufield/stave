package scripts_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// awsReplies is an account with one resource of each kind.
var awsReplies = map[string]string{
	"sts-get-caller-identity":                        `111122223333`,
	"iam-get-account-authorization-details":          `{"UserDetailList":[{"UserName":"u"}]}`,
	"iam-get-account-password-policy":                `{"PasswordPolicy":{"MinimumPasswordLength":8}}`,
	"iam-get-account-summary":                        `{"SummaryMap":{"AccountMFAEnabled":1,"AccountAccessKeysPresent":0}}`,
	"iam-list-roles":                                 `{"Roles":[{"RoleName":"r","Arn":"arn:aws:iam::111122223333:role/r"}]}`,
	"iam-list-attached-role-policies":                `{"AttachedPolicies":[{"PolicyArn":"arn:aws:iam::aws:policy/AdministratorAccess"}]}`,
	"iam-list-role-tags":                             `{"Tags":[{"Key":"k","Value":"v"}]}`,
	"iam-list-role-policies":                         `{"PolicyNames":["p1","p2"]}`,
	"iam-get-role-policy":                            `{"RoleName":"r","PolicyDocument":{}}`,
	"iam-list-users":                                 `{"Users":[{"UserName":"u"}]}`,
	"iam-list-user-policies":                         `{"PolicyNames":["p"]}`,
	"iam-get-user-policy":                            `{"UserName":"u","PolicyDocument":{}}`,
	"iam-list-groups":                                `{"Groups":[{"GroupName":"g"}]}`,
	"iam-list-group-policies":                        `{"PolicyNames":["p"]}`,
	"iam-get-group-policy":                           `{"GroupName":"g","PolicyDocument":{}}`,
	"s3api-list-buckets":                             `{"Buckets":[{"Name":"b"}]}`,
	"s3api-get-public-access-block":                  `{"PublicAccessBlockConfiguration":{"BlockPublicAcls":false}}`,
	"s3api-get-bucket-encryption":                    `{"ServerSideEncryptionConfiguration":{"Rules":[]}}`,
	"s3api-get-bucket-tagging":                       `{"TagSet":[{"Key":"k","Value":"v"}]}`,
	"s3api-get-bucket-policy":                        `{"Policy":"{}"}`,
	"s3api-get-bucket-acl":                           `{"Grants":[{}]}`,
	"s3api-get-bucket-versioning":                    `{"Status":"Suspended"}`,
	"s3api-get-bucket-logging":                       `{"LoggingEnabled":{}}`,
	"s3api-get-bucket-ownership-controls":            `{"OwnershipControls":{}}`,
	"s3api-get-bucket-lifecycle-configuration":       `{"Rules":[{}]}`,
	"s3api-get-object-lock-configuration":            `{"ObjectLockConfiguration":{}}`,
	"s3api-get-bucket-website":                       `{"IndexDocument":{}}`,
	"s3api-get-bucket-cors":                          `{"CORSRules":[{}]}`,
	"ec2-describe-volumes":                           `{"Volumes":[{"VolumeId":"v"}]}`,
	"ec2-describe-security-groups":                   `{"SecurityGroups":[{"GroupId":"sg"}]}`,
	"ec2-describe-network-interfaces":                `{"NetworkInterfaces":[{}]}`,
	"ec2-describe-instances":                         `{"Reservations":[{"Instances":[{"InstanceId":"i"}]}]}`,
	"ec2-describe-instance-attribute":                `{"UserData":{"Value":"eA=="}}`,
	"cloudtrail-describe-trails":                     `{"trailList":[{"Name":"t"}]}`,
	"cloudtrail-get-event-selectors":                 `{"EventSelectors":[{}]}`,
	"configservice-describe-configuration-recorders": `{"ConfigurationRecorders":[{"name":"default"}]}`,
	"opensearch-list-domain-names":                   `{"DomainNames":[{"DomainName":"d"}]}`,
	"opensearch-describe-domain":                     `{"DomainStatus":{"DomainName":"d"}}`,
	"cloudwatch-describe-alarms":                     `{"MetricAlarms":[{"AlarmName":"a"}]}`,
	"kms-list-keys":                                  `{"Keys":[{"KeyId":"k","KeyArn":"arn:aws:kms:us-east-1:111122223333:key/k"}]}`,
	"kms-get-key-rotation-status":                    `{"KeyRotationEnabled":false}`,
	"kms-get-key-policy":                             `{"Policy":"{}"}`,
	"ses-list-identities":                            `{"Identities":["example.com"]}`,
	"ses-get-identity-dkim-attributes":               `{"DkimAttributes":{"example.com":{}}}`,
	"ses-list-identity-policies":                     `{"PolicyNames":["p"]}`,
}

const throttled = "\nAn error occurred (Throttling) when calling the operation: Rate exceeded\n"

// account runs aws-snapshot.sh in tmp and returns the raw files and the output.
// change replaces replies: a value that starts with { is a reply, any other is an error.
func account(t *testing.T, tmp string, change map[string]string) (map[string]string, string, error) {
	t.Helper()
	if _, err := exec.LookPath("jq"); err != nil {
		t.Skip("jq is not installed")
	}
	script, err := filepath.Abs("aws-snapshot.sh")
	if err != nil {
		t.Fatal(err)
	}
	replies := filepath.Join(tmp, "replies")
	if err := os.RemoveAll(replies); err != nil {
		t.Fatal(err)
	}
	for call, reply := range awsReplies {
		if r, ok := change[call]; ok {
			reply = r
		}
		ext := ".json"
		if strings.Contains(reply, "An error occurred") {
			ext = ".err"
		}
		write(t, filepath.Join(replies, call+ext), reply, 0o600)
	}
	write(t, filepath.Join(tmp, "bin", "aws"), fakeAWS, 0o700)
	cmd := exec.Command("bash", script, "snap")
	cmd.Dir = tmp
	cmd.Env = append(os.Environ(), "PATH="+filepath.Join(tmp, "bin")+":"+os.Getenv("PATH"), "REPLIES="+replies)
	out, runErr := cmd.CombinedOutput()
	raw := map[string]string{}
	files, err := filepath.Glob(filepath.Join(tmp, "snap", "raw", "*"))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		raw[filepath.Base(f)] = string(b)
	}
	return raw, string(out), runErr
}

// A call that fails is "not collected": the snapshot says nothing about it, and
// never that there is nothing. Each call of the script fails once. The second
// run goes into the folder of a first one that worked.
func TestAccountSnapshotNeverTurnsAFailureIntoNone(t *testing.T) {
	t.Parallel()
	full, out, err := account(t, t.TempDir(), nil)
	if err != nil || strings.Contains(out, "Not collected") {
		t.Fatalf("every call works: %v\n%s", err, out)
	}
	for call := range awsReplies {
		for kind, failure := range map[string]string{"denied": denied, "throttled": throttled} {
			t.Run(call+" "+kind, func(t *testing.T) {
				t.Parallel()
				tmp := t.TempDir()
				if _, out, err := account(t, tmp, nil); err != nil {
					t.Fatalf("%v\n%s", err, out)
				}
				raw, out, err := account(t, tmp, map[string]string{call: failure})
				if call == "sts-get-caller-identity" { // no access: stop, and keep the earlier files
					if err == nil || len(raw) != len(full) {
						t.Errorf("error %v, %d files, want an error and %d\n%s", err, len(raw), len(full), out)
					}
					return
				}
				if err != nil {
					t.Fatalf("%v\n%s", err, out)
				}
				service, operation, _ := strings.Cut(call, "-")
				if !strings.Contains(out, "Not collected") || !strings.Contains(out, service+" "+operation) {
					t.Errorf("the output doesn't name the call:\n%s", out)
				}
				changed := 0
				for name, content := range full {
					got, exists := raw[name]
					switch {
					case exists && got == content:
						continue
					case exists && strings.TrimSpace(got) != `{"Error":{"Code":"AccessDenied"}}`:
						t.Errorf("%s says %s", name, got)
					}
					changed++
				}
				if changed == 0 && call != "iam-list-role-policies" { // names only, not saved
					t.Errorf("no file of the failed call is missing: %v", raw)
				}
				for name := range raw {
					if _, ok := full[name]; !ok {
						t.Errorf("left behind: %s", name)
					}
				}
			})
		}
	}
}

// S3 answers a setting that isn't configured with an error, except when the
// bucket itself is gone.
func TestAccountSnapshotS3NotConfigured(t *testing.T) {
	t.Parallel()
	say := func(code string) string { return "\nAn error occurred (" + code + ") when calling the operation: x\n" }
	raw, out, err := account(t, t.TempDir(), map[string]string{"s3api-get-bucket-policy": say("NoSuchBucketPolicy"), "s3api-get-bucket-acl": say("NoSuchBucket")})
	if err != nil || strings.TrimSpace(raw["s3-policy-b.json"]) != "{}" || raw["s3-acl-b.json"] != "" {
		t.Errorf("%v, policy %q, ACL %q\n%s", err, raw["s3-policy-b.json"], raw["s3-acl-b.json"], out)
	}
}

// One inline policy that can't be read makes all those of the role unknown: the
// others alone would look complete.
func TestAccountSnapshotInlinePoliciesAreAllOrNothing(t *testing.T) {
	t.Parallel()
	raw, _, err := account(t, t.TempDir(), map[string]string{"iam-get-role-policy": denied})
	if err != nil || slices.ContainsFunc(keys(raw), func(n string) bool { return strings.HasPrefix(n, "inline-role-") }) {
		t.Errorf("%v, %v", err, keys(raw))
	}
}

// Without credentials there is no snapshot.
func TestAccountSnapshotWithoutAccess(t *testing.T) {
	t.Parallel()
	change := map[string]string{}
	for call := range awsReplies {
		change[call] = denied
	}
	for _, sts := range []string{denied, awsReplies["sts-get-caller-identity"]} {
		change["sts-get-caller-identity"] = sts
		raw, out, err := account(t, t.TempDir(), change)
		if err == nil || len(raw) != 0 || strings.Contains(out, "Next steps") {
			t.Errorf("error %v, files %v\n%s", err, keys(raw), out)
		}
	}
}

func keys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
