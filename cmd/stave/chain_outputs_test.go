package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// chainFixture completes two built-in chains on one PHI bucket: one made of
// markers only, and one that needs a violation. "closed" is the same data with
// the bucket tagged as public, and no violation of its own.
func chainFixture(t *testing.T) (dir string, run func(args ...string) string) {
	t.Helper()
	dir = t.TempDir()
	for _, d := range []string{"controls", "markers", "open", "closed"} {
		if err := os.Mkdir(filepath.Join(dir, d), 0o750); err != nil {
			t.Fatal(err)
		}
	}
	for path, dirs := range map[string][]string{
		"s3/marker/CTL.S3.MARKER.PHI.001.yaml":                         {"controls", "markers"},
		"bedrock/knowledgebase/CTL.BEDROCK.KB.MARKER.INDEXES.001.yaml": {"controls", "markers"},
		"cognito/idpool/CTL.COGNITO.IDPOOL.UNAUTH.S3.001.yaml":         {"controls"},
	} {
		for _, d := range dirs {
			writeFile(t, filepath.Join(dir, d, filepath.Base(path)), []byte(readFile(t, filepath.Join("../../internal/controls", path))))
		}
	}
	for id, field := range map[string]string{"CTL.TEST.PUBLIC.001": "public", "CTL.TEST.UNREAD.001": "unread"} {
		writeFile(t, filepath.Join(dir, "controls", id+".yaml"), []byte(`dsl_version: ctrl.v1
id: `+id+`
name: Name of `+id+`
description: Test control.
domain: exposure
severity: high
classification: state_assertion
type: unsafe_state
applicable_asset_types: [aws_s3_bucket]
unsafe_predicate:
  all:
    - field: properties.storage.`+field+`
      op: eq
      value: true
`))
	}
	for name, bucket := range map[string]string{"open": `"public":true,"tags":{"data-classification":"phi"}`, "closed": `"public":false,"tags":{"data-classification":"public"}`} {
		writeFile(t, filepath.Join(dir, name, "a.json"), []byte(`{"schema_version":"obs.v0.1","captured_at":"2026-01-01T00:00:00Z","source":"deployed","assets":[`+
			`{"id":"arn:aws:s3:::box","type":"aws_s3_bucket","vendor":"aws","properties":{"storage":{"kind":"bucket",`+bucket+`}}},`+
			`{"id":"kb","type":"aws_bedrock_knowledge_base","vendor":"aws","properties":{"ai":{"kind":"bedrock_knowledge_base","knowledge_base":{"target_bucket_arn":"arn:aws:s3:::box"}}}},`+
			`{"id":"pool","type":"aws_cognito_identity_pool","vendor":"aws","properties":{"identity":{"kind":"cognito_identity_pool","access":{"allow_unauthenticated":true},`+
			`"cognito":{"unauth_role_has_s3":true,"target_bucket_arn":"arn:aws:s3:::box"}}}}]}`))
	}
	return dir, func(args ...string) string {
		t.Helper()
		c := exec.CommandContext(t.Context(), "stave", args...)
		c.Dir = dir
		out, err := c.Output()
		if code := c.ProcessState.ExitCode(); code != 0 && code != 3 && code != 5 {
			t.Fatalf("stave %v: %v: %s", args, err, out)
		}
		return string(out)
	}
}

// Every output that lists findings must name a completed chain. A chain has no
// control and no asset type, so a line built for a single finding is blank.
func TestChainIsNamedInEveryOutput(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("runs the stave binary")
	}
	dir, stave := chainFixture(t)
	apply := func(obs, controls string, more ...string) string {
		return stave(append([]string{"apply", "--observations", obs, "--controls", controls, "--eval-time", "2026-01-02T00:00:00Z"}, more...)...)
	}
	for _, obs := range []string{"open", "closed"} {
		writeFile(t, filepath.Join(dir, obs+".json"), []byte(apply(obs, "controls", "--include-atomic", "-f", "json")))
	}

	const listed = `findings:
  Attack chain bedrock_rag_phi_exposure on arn:aws:s3:::box
    Bedrock knowledge base indexes an S3 bucket AND that bucket carries the data-classification=phi marker.
  Attack chain cognito_unauth_phi_s3 on arn:aws:s3:::box
    Cognito identity pool admits anonymous AWS credentials AND its unauthenticated role carries S3 actions AND the action target is an S3 bucket tagged data-classification=phi.
  CTL.TEST.PUBLIC.001 on arn:aws:s3:::box (aws_s3_bucket)
`
	if got := stave("diff", "closed.json", "open.json", "-f", "text"); !strings.Contains(got, "New "+listed) {
		t.Errorf("diff, new chains:\n%s", got)
	}
	if got := stave("diff", "open.json", "closed.json", "-f", "text"); !strings.Contains(got, "Resolved "+listed) {
		t.Errorf("diff, resolved chains:\n%s", got)
	}

	// Markers are not findings, so this report has a chain and no finding.
	for _, more := range [][]string{nil, {"-v"}, {"--all"}} {
		got := apply("open", "markers", more...)
		if !strings.Contains(got, "bedrock_rag_phi_exposure") || strings.Contains(got, "No violations") || strings.Contains(got, "All evaluated controls passed") {
			t.Errorf("apply %v on a completed chain:\n%s", more, got)
		}
	}
	if got := apply("open", "controls", "--all"); strings.Index(got, "bedrock_rag_phi_exposure") > strings.Index(got, "CTL.TEST.PUBLIC.001") {
		t.Errorf("--all must list chains first:\n%s", got)
	}

	comment := filepath.Join(dir, "comment.md")
	for _, controls := range []string{"controls", "markers"} {
		writeFile(t, filepath.Join(dir, "pr.json"), []byte(apply("open", controls, "--include-atomic", "-f", "json")))
		if out, err := exec.CommandContext(t.Context(), "python3", filepath.Join(actionDir, "stave_pr_report.py"),
			"--findings", filepath.Join(dir, "pr.json"), "--out", comment).CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		got := readFile(t, comment)
		if !strings.Contains(got, "| `bedrock_rag_phi_exposure` | `box` | Bedrock knowledge base indexes an S3 bucket AND that bucket carries the data-classification=phi marker. |") || strings.Contains(got, "o findings") {
			t.Errorf("PR comment with %s:\n%s", controls, got)
		}
		if i := strings.Index(got, "`CTL.TEST.PUBLIC.001`"); i >= 0 && i < strings.Index(got, "`bedrock_rag_phi_exposure`") {
			t.Errorf("the PR comment must list chains first:\n%s", got)
		}
	}

	var sarif struct {
		Runs []struct {
			Tool struct {
				Driver struct{ Rules []struct{ ID string } }
			}
			Results []struct {
				RuleID    string
				RuleIndex int
			}
		}
	}
	if err := json.Unmarshal([]byte(apply("open", "controls", "--include-atomic", "-f", "sarif")), &sarif); err != nil {
		t.Fatal(err)
	}
	rules, seen := sarif.Runs[0].Tool.Driver.Rules, map[string]bool{}
	for _, r := range sarif.Runs[0].Results {
		seen[r.RuleID] = true
		if r.RuleIndex >= len(rules) || rules[r.RuleIndex].ID != r.RuleID {
			t.Errorf("SARIF: %s points at rule %d, which is another rule", r.RuleID, r.RuleIndex)
		}
	}
	if !seen["bedrock_rag_phi_exposure"] || !seen["CTL.TEST.UNREAD.001"] {
		t.Errorf("SARIF lacks the chain or the undecided control: %v", seen)
	}
}
