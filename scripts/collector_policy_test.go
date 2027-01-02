package scripts_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// serviceOf and actionOf name what differs between the AWS CLI and IAM:
// https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazons3.html
var (
	serviceOf = map[string]string{"s3api": "s3", "configservice": "config", "opensearch": "es"}
	actionOf  = map[string]string{
		"s3api list-buckets":                       "s3:ListAllMyBuckets",
		"s3api get-bucket-encryption":              "s3:GetEncryptionConfiguration",
		"s3api get-public-access-block":            "s3:GetBucketPublicAccessBlock",
		"s3api get-bucket-lifecycle-configuration": "s3:GetLifecycleConfiguration",
		"s3api get-object-lock-configuration":      "s3:GetBucketObjectLockConfiguration",
		"s3api get-bucket-cors":                    "s3:GetBucketCORS",
	}
)

// requiredAction is the IAM action that allows an AWS CLI call.
func requiredAction(service, operation string) string {
	if action := actionOf[service+" "+operation]; action != "" {
		return action
	}
	if s := serviceOf[service]; s != "" {
		service = s
	}
	action := service + ":"
	for word := range strings.SplitSeq(operation, "-") {
		action += strings.ToUpper(word[:1]) + word[1:]
	}
	return action
}

func policyFile(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "docs", "trust", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func policyActions(t *testing.T) []string {
	t.Helper()
	var policy struct {
		Statement []struct{ Action []string }
	}
	if err := json.Unmarshal(policyFile(t, "collector-policy/collector-policy.json"), &policy); err != nil {
		t.Fatal(err)
	}
	var actions []string
	for _, s := range policy.Statement {
		actions = append(actions, s.Action...)
	}
	if len(actions) == 0 {
		t.Fatal("collector-policy.json allows nothing")
	}
	slices.Sort(actions)
	return actions
}

// The page, the role and the proof show the actions of collector-policy.json.
func TestCollectorPolicyIsTheSameEverywhere(t *testing.T) {
	want := policyActions(t)
	same := func(file string, got []string) {
		t.Helper()
		slices.Sort(got)
		for _, a := range want {
			if !slices.Contains(got, a) {
				t.Errorf("%s lacks %s", file, a)
			}
		}
		for i, a := range got {
			if !slices.Contains(want, a) {
				t.Errorf("%s has %s, collector-policy.json doesn't", file, a)
			}
			if i > 0 && got[i-1] == a {
				t.Errorf("%s has %s twice", file, a)
			}
		}
	}

	var role struct {
		Resources map[string]struct {
			Properties struct {
				Policies []struct {
					PolicyDocument struct {
						Statement []struct {
							Action []string `yaml:"Action"`
						} `yaml:"Statement"`
					} `yaml:"PolicyDocument"`
				} `yaml:"Policies"`
			} `yaml:"Properties"`
		} `yaml:"Resources"`
	}
	if err := yaml.Unmarshal(policyFile(t, "collector-policy/collector-role.yaml"), &role); err != nil {
		t.Fatal(err)
	}
	var granted []string
	for _, r := range role.Resources {
		for _, p := range r.Properties.Policies {
			for _, s := range p.PolicyDocument.Statement {
				granted = append(granted, s.Action...)
			}
		}
	}
	same("collector-role.yaml", granted)

	proof := string(policyFile(t, "collector-policy/verify-readonly.smt2"))
	var proved []string
	for _, m := range regexp.MustCompile(`\(is-read-only \(verb "([^"]+)"\)\)`).FindAllStringSubmatch(proof, -1) {
		proved = append(proved, m[1])
	}
	same("verify-readonly.smt2", proved)

	// | Service | Actions | What It Reads |
	page := string(policyFile(t, "collector-policy.md"))
	services := map[string]bool{}
	var listed []string
	for _, m := range regexp.MustCompile(`(?m)^\| (\w+) \| (\w+(?:, \w+)*) \|`).FindAllStringSubmatch(page, -1) {
		service := strings.ToLower(m[1])
		if service == "service" {
			continue
		}
		if s := serviceOf[service]; s != "" {
			service = s
		}
		services[service] = true
		for action := range strings.SplitSeq(m[2], ", ") {
			listed = append(listed, service+":"+action)
		}
	}
	same("collector-policy.md", listed)

	for file, text := range map[string]string{"collector-policy.md": page, "verify-readonly.smt2": proof} {
		counts := regexp.MustCompile(`(\d+) actions`).FindAllStringSubmatch(text, -1)
		if len(counts) == 0 {
			t.Errorf("%s doesn't say how many actions there are", file)
		}
		for _, m := range counts {
			if m[1] != strconv.Itoa(len(want)) {
				t.Errorf("%s says %s, want %d", file, m[0], len(want))
			}
		}
	}
	if say := strconv.Itoa(len(services)) + " AWS services"; !strings.Contains(page, say) {
		t.Errorf("collector-policy.md doesn't say %q", say)
	}
}

func TestCollectorPolicyIsReadOnly(t *testing.T) {
	readOnly := regexp.MustCompile(`^[a-z0-9-]+:(Get|List|Describe)[A-Za-z]+$`)
	for _, a := range policyActions(t) {
		if !readOnly.MatchString(a) {
			t.Errorf("%s isn't Get, List or Describe", a)
		}
	}
}

// awsReplies has every call of aws-snapshot.sh: TestAccountSnapshotNeverTurnsAFailureIntoNone
// fails when one is missing there, or not made.
func TestCollectorPolicyAllowsTheScript(t *testing.T) {
	allowed := policyActions(t)
	for call := range awsReplies {
		service, operation, _ := strings.Cut(call, "-")
		if need := requiredAction(service, operation); !slices.Contains(allowed, need) {
			t.Errorf("aws %s %s needs %s, which collector-policy.json doesn't allow", service, operation, need)
		}
	}
}

// capture.md is for those who make the calls themselves, with the same role.
func TestCollectorPolicyAllowsManualCapture(t *testing.T) {
	page, err := os.ReadFile("../docs/transform/capture.md")
	if err != nil {
		t.Fatal(err)
	}
	allowed := policyActions(t)
	code := regexp.MustCompile("(?s)```.*?```").ReplaceAllString(string(page), "")
	calls := regexp.MustCompile("`aws\\s+([a-z0-9]+)\\s+([a-z0-9-]+)").FindAllStringSubmatch(code, -1)
	if len(calls) == 0 {
		t.Fatal("capture.md names no AWS command")
	}
	for _, c := range calls {
		if need := requiredAction(c[1], c[2]); !slices.Contains(allowed, need) {
			t.Errorf("aws %s %s needs %s, which collector-policy.json doesn't allow", c[1], c[2], need)
		}
	}
	// Without its service, a command can't be checked.
	for _, c := range regexp.MustCompile("`(?:get|list|describe)-[a-z-]+`").FindAllString(code, -1) {
		t.Errorf("capture.md: write %s as `aws SERVICE ...`", c)
	}
}

// The advice for missing root user data names only what the collector's role allows.
func TestIAMIncompleteAdviceFitsTheCollector(t *testing.T) {
	raw, err := os.ReadFile("../internal/controls/iam/misc/CTL.IAM.INCOMPLETE.001.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var control struct {
		Remediation struct{ Action string }
	}
	if err := yaml.Unmarshal(raw, &control); err != nil {
		t.Fatal(err)
	}
	named := regexp.MustCompile(`iam:\w+`).FindAllString(control.Remediation.Action, -1)
	if len(named) == 0 {
		t.Error("the advice names no IAM action")
	}
	for _, a := range named {
		if !slices.Contains(policyActions(t), a) {
			t.Errorf("the advice names %s, which collector-policy.json doesn't allow", a)
		}
	}
}
