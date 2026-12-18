package stave

import (
	"context"
	"os"
	"testing"
	"testing/fstest"

	"github.com/sufield/stave/pkg/stave/template"
)

// template verify used to print OK without evaluating anything. It must
// now evaluate the fixture and fail when an expected finding is missing.
func TestVerifyTemplate(t *testing.T) {
	snap, err := os.ReadFile("../../examples/demo-s3-public-read/fixtures/observations/2026-01-15T000000Z.json")
	if err != nil {
		t.Fatal(err)
	}
	tmpl := template.Template{
		Metadata: template.Metadata{Name: "t"},
		Controls: template.Selection{Include: []string{"CTL.S3.OWNERSHIP.*"}},
		Fixture:  template.Fixture{Snapshot: "snap.json", ExpectedFindings: "expected.jsonl"},
	}
	run := func(expected string) template.VerifyResult {
		t.Helper()
		fsys := fstest.MapFS{
			"t/snap.json":      {Data: snap},
			"t/expected.jsonl": {Data: []byte(expected)},
		}
		res, err := VerifyTemplate(context.Background(), tmpl, fsys)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}

	if res := run(`{"control_id":"CTL.S3.OWNERSHIP.001","resource_id":"corp-analytics-exports"}` + "\n"); !res.Pass() {
		t.Fatalf("expected PASS, got missing=%v unexpected=%v", res.Missing, res.Unexpected)
	}
	if res := run(`{"control_id":"CTL.DOES.NOT.EXIST.001","resource_id":"corp-analytics-exports"}` + "\n"); res.Pass() || len(res.Missing) != 1 || len(res.Unexpected) != 1 {
		t.Fatalf("expected FAIL with 1 missing and 1 unexpected, got %+v", res)
	}
}

func TestSelects(t *testing.T) {
	sel := template.Selection{Include: []string{"CTL.IAM.*"}, Exclude: []string{"CTL.IAM.ROOT.*"}}
	for id, want := range map[string]bool{
		"CTL.IAM.POLICY.ADMIN.001": true,
		"CTL.IAM.ROOT.MFA.001":     false,
		"CTL.S3.PUBLIC.001":        false,
	} {
		if got := selects(sel, id); got != want {
			t.Errorf("selects(%s) = %v, want %v", id, got, want)
		}
	}
	if !selects(template.Selection{}, "CTL.ANY.001") {
		t.Error("no includes must select everything")
	}
}

// Every built-in template must pass its own fixture, so a renamed control
// or a changed asset shape cannot leave a shipped template broken.
func TestVerifyTemplate_BuiltinTemplatesPass(t *testing.T) {
	all, err := template.LoadFromFS(template.BuiltinFS(), ".")
	if err != nil {
		t.Fatal(err)
	}
	if len(all) == 0 {
		t.Fatal("no built-in templates loaded")
	}
	for _, tm := range all {
		res, err := VerifyTemplate(context.Background(), tm, template.BuiltinFS())
		if err != nil {
			t.Errorf("%s: %v", tm.Metadata.Name, err)
			continue
		}
		if !res.Pass() {
			t.Errorf("%s fails its fixture: missing=%v unexpected=%v (update internal/templates/%s/fixtures)",
				tm.Metadata.Name, res.Missing, res.Unexpected, tm.Metadata.Name)
		}
	}
}

// "auto" selects every control; it is not a glob.
func TestSelects_Auto(t *testing.T) {
	if !selects(template.Selection{Include: []string{"auto"}}, "CTL.S3.PUBLIC.001") {
		t.Fatal(`include "auto" must select every control`)
	}
	if selects(template.Selection{Include: []string{"auto"}, Exclude: []string{"CTL.S3.*"}}, "CTL.S3.PUBLIC.001") {
		t.Fatal("exclude must still apply with auto")
	}
}
