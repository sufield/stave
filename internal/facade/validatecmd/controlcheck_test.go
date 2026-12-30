package validatecmd

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	contractvalidator "github.com/sufield/stave/internal/contracts/validator"
	"github.com/sufield/stave/internal/core/diag"
)

// Each testdata/invalid-controls/<RULE_ID>.yaml is a catalog control with
// exactly one defect: lint must report that rule and nothing else. Each
// near-miss/<RULE_ID>.yaml is a valid control close to that defect: lint
// must report nothing.
func TestLintControlFixtures(t *testing.T) {
	dir := filepath.Join("..", "..", "..", "testdata", "invalid-controls")
	files, err := filepath.Glob(filepath.Join(dir, "*.yaml"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no fixtures in %s: %v", dir, err)
	}
	near, _ := filepath.Glob(filepath.Join(dir, "near-miss", "*.yaml"))
	for _, f := range append(files, near...) {
		var want []string
		if filepath.Base(filepath.Dir(f)) != "near-miss" {
			want = []string{strings.TrimSuffix(filepath.Base(f), ".yaml")}
		}
		t.Run(strings.TrimPrefix(f, dir+string(filepath.Separator)), func(t *testing.T) {
			data, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			findings, err := LintControl(data, f)
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, fd := range findings {
				got = append(got, string(fd.RuleID))
				if line, _ := fd.Resource.Get("line"); line == "" || line == "0" {
					t.Errorf("%s finding has no line", fd.RuleID)
				}
			}
			slices.Sort(got)
			got = slices.Compact(got)
			if !slices.Equal(got, want) {
				for _, fd := range findings {
					t.Logf("%s: %s", fd.RuleID, fd.Message)
				}
				t.Errorf("rules = %v, want %v", got, want)
			}
		})
	}
}

// A type that isn't in asset-types.json is a warning, not an error: people
// write controls for their own types. A misspelled one gets the right name.
func TestLintNamesTheClosestAssetType(t *testing.T) {
	f := filepath.Join("..", "..", "..", "testdata", "invalid-controls", "CONTROL_UNKNOWN_ASSET_TYPE.yaml")
	base, err := os.ReadFile(f)
	if err != nil {
		t.Fatal(err)
	}
	for assetType, want := range map[string]string{
		"aws_s3_buckett":     "Did you mean aws_s3_bucket? Correct the name",
		"aws_efs_filesystem": "Did you mean aws_efs_file_system? Correct the name",
		"my_company_thing":   "Correct the name, or keep it",
	} {
		data := bytes.Replace(base, []byte("aws_codebuild_projects"), []byte(assetType), 1)
		findings, err := LintControl(data, f)
		if err != nil {
			t.Fatal(err)
		}
		if len(findings) != 1 || findings[0].RuleID != diag.RuleControlUnknownAssetType || findings[0].IsError() || !strings.HasPrefix(findings[0].Remediation, want) {
			t.Errorf("%s: %v, want one warning with the fix %q", assetType, findings, want)
		}
	}
}

// Every row of the dsl_version policy (internal/controls/MIGRATION.md): the
// gate accepts ctrl.v1 and ctrl.v1.MINOR.PATCH up to the supported minor,
// and the 1.1.0 rules are errors only for controls that declare 1.1.0.
func TestControlVersionPolicy(t *testing.T) {
	base, err := os.ReadFile(filepath.Join("..", "..", "..", "testdata", "invalid-controls", "CONTROL_CONTRADICTION.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	const (
		warn = iota
		fail
		upgrade
		reject
	)
	rows := []struct {
		version string
		want    int
	}{
		{"ctrl.v1", warn}, {"ctrl.v1.0.0", warn}, {"ctrl.v1.0.7", warn},
		{"ctrl.v1.1.0", fail}, {"ctrl.v1.1.4", fail},
		{"ctrl.v1.2.0", upgrade},
		{"ctrl.v2", reject}, {"ctrl.v99.0", reject},
		{"ctrl.v1.1", reject}, {"ctrl.v01.1.0", reject}, {"ctrl.v1.1.0-rc.1", reject}, {"1.1.0", reject},
	}
	for _, row := range rows {
		t.Run(row.version, func(t *testing.T) {
			data := strings.Replace(string(base), "dsl_version: ctrl.v1\n", "dsl_version: "+row.version+"\n", 1)
			issues, err := contractvalidator.New().ValidateControlYAML([]byte(data))
			if err != nil {
				t.Fatal(err)
			}
			if row.want == upgrade || row.want == reject {
				if !issues.Failed() || issues.Findings[0].RuleID != diag.RuleUnsupportedSchemaVersion {
					t.Fatalf("want %s, got %v", diag.RuleUnsupportedSchemaVersion, issues.Findings)
				}
				upgradeHint := strings.Contains(issues.Findings[0].Remediation, "Upgrade Stave")
				if upgradeHint != (row.want == upgrade) {
					t.Errorf("fix = %q", issues.Findings[0].Remediation)
				}
				// stave lint --in <file> --kind control takes the explicit-kind path; it must reject too.
				res, err := ValidateContent([]byte(data), "test.yaml", "control", "", false, "text", "", false, false, "", "", testLabel, testExec)
				if err != nil {
					t.Fatal(err)
				}
				if res.ExitErr == nil || !strings.Contains(string(res.Output), string(diag.RuleUnsupportedSchemaVersion)) {
					t.Errorf("lint --kind control accepted it: %s", res.Output)
				}
				return
			}
			if issues != nil && issues.Failed() {
				t.Fatalf("rejected: %v", issues.Findings)
			}
			findings, err := LintControl([]byte(data), "test.yaml")
			if err != nil {
				t.Fatal(err)
			}
			if len(findings) != 1 || findings[0].RuleID != diag.RuleControlContradiction {
				t.Fatalf("findings = %v", findings)
			}
			if findings[0].IsError() != (row.want == fail) {
				t.Errorf("severity = %s", findings[0].Severity)
			}
		})
	}
}
