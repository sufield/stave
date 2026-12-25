package sarif

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/sufield/stave/internal/core/diag"
)

func TestWriteLint(t *testing.T) {
	cwd, _ := os.Getwd()
	withLine := diag.NewFinding(diag.RuleControlContradiction).Error().Message("never fires").Remediation("remove one rule").Build()
	withLine.Resource.Set("file", filepath.Join(cwd, "controls", "a.yaml"))
	withLine.Resource.Set("line", "12")
	noLine := diag.NewFinding(diag.RuleControlTautology).Warning().Message("always fires").Build()
	noLine.Resource.Set("file", "controls/b.yaml")

	var buf bytes.Buffer
	if err := WriteLint(&buf, []diag.Finding{withLine, noLine}, "test"); err != nil {
		t.Fatal(err)
	}
	// kernel.ControlID rejects rule IDs on decode, so read the log loosely.
	var got struct {
		Runs []struct {
			Tool struct {
				Driver struct{ Rules []struct{ ID string } }
			}
			Results []struct {
				Level      string
				Locations  []sarifLocation
				Properties map[string]any
			}
		}
	}
	if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	rs := got.Runs[0].Results
	if len(rs) != 2 || len(got.Runs[0].Tool.Driver.Rules) != 2 {
		t.Fatalf("got %d results, %d rules; want 2 and 2", len(rs), len(got.Runs[0].Tool.Driver.Rules))
	}
	first := rs[0].Locations[0].PhysicalLocation
	if rs[0].Level != "error" || first.ArtifactLocation.URI != "controls/a.yaml" || first.Region == nil || first.Region.StartLine != 12 {
		t.Errorf("first result: level %s, uri %s, region %+v", rs[0].Level, first.ArtifactLocation.URI, first.Region)
	}
	if rs[0].Properties["fix"] != "remove one rule" {
		t.Errorf("fix = %v", rs[0].Properties["fix"])
	}
	if second := rs[1].Locations[0].PhysicalLocation; rs[1].Level != "warning" || second.Region != nil {
		t.Errorf("second result: level %s, region %+v; want warning and no region", rs[1].Level, second.Region)
	}
}
