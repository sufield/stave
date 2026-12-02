package text

import (
	"bytes"
	"strings"
	"testing"

	"github.com/sufield/stave/internal/core/asset"
	appcontracts "github.com/sufield/stave/internal/core/contracts"
	policy "github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/internal/core/evaluation"
	"github.com/sufield/stave/internal/core/kernel"
	"github.com/sufield/stave/internal/core/predicate"
)

// indeterminate builds one indeterminate (control, asset) result whose
// evidence reports the given fields as absent.
func indeterminate(control, assetID string, sev policy.Severity, missing ...string) appcontracts.EnrichedFinding {
	var mcs []policy.Misconfiguration
	for _, m := range missing {
		mcs = append(mcs, policy.Misconfiguration{
			Property:    predicate.NewFieldPath("properties." + m),
			FieldAbsent: true,
		})
	}
	return appcontracts.EnrichedFinding{Finding: evaluation.Finding{
		ControlID:       kernel.ControlID(control),
		AssetID:         asset.ID(assetID),
		ControlSeverity: sev,
		Evidence:        evaluation.Evidence{Misconfigurations: mcs},
	}}
}

func renderIndeterminate(t *testing.T, showAll bool, fs ...appcontracts.EnrichedFinding) string {
	t.Helper()
	var buf bytes.Buffer
	w := &FindingWriter{ShowAllIndeterminate: showAll}
	w.writeIndeterminate(&drawer{w: &buf}, &appcontracts.EnrichedResult{IndeterminateFindings: fs})
	return buf.String()
}

func TestWriteIndeterminate_ListsEachControlOnce(t *testing.T) {
	out := renderIndeterminate(t, true,
		indeterminate("CTL.IAM.BOUNDARY.001", "arn:aws:iam::1:role/danger-role", policy.SeverityMedium, "identity.role.has_permissions_boundary"),
		indeterminate("CTL.IAM.BOUNDARY.001", "arn:aws:iam::1:user/data2", policy.SeverityMedium, "identity.role.has_permissions_boundary"),
		indeterminate("CTL.IAM.BOUNDARY.001", "arn:aws:iam::1:user/notabackdoor", policy.SeverityMedium, "identity.role.has_permissions_boundary"),
		indeterminate("CTL.EC2.AMI.BLOCKPUBLIC.001", "arn:aws:ec2:us-east-1:1:instance/i-1", policy.SeverityHigh, "compute.image_block_public_access"),
	)

	if n := strings.Count(out, "BOUNDARY.001"); n != 1 {
		t.Errorf("BOUNDARY.001 appears %d times, want 1:\n%s", n, out)
	}
	for _, a := range []string{"danger-role", "data2", "notabackdoor"} {
		if !strings.Contains(out, a) {
			t.Errorf("asset %q missing from grouped row:\n%s", a, out)
		}
	}
	if !strings.Contains(out, "Indeterminate (2 controls on 4 assets)") {
		t.Errorf("header must count unique controls:\n%s", out)
	}
}

func TestWriteIndeterminate_MissingFieldsDeduplicatedPerControl(t *testing.T) {
	out := renderIndeterminate(t, true,
		indeterminate("CTL.IAM.BOUNDARY.001", "role/a", policy.SeverityMedium, "identity.role.has_permissions_boundary"),
		indeterminate("CTL.IAM.BOUNDARY.001", "role/b", policy.SeverityMedium, "identity.role.has_permissions_boundary"),
	)
	if n := strings.Count(out, "identity.role.has_permissions_boundary"); n != 1 {
		t.Errorf("missing field listed %d times, want 1:\n%s", n, out)
	}
}

func TestWriteIndeterminate_DefaultCapCountsControlsNotPairs(t *testing.T) {
	var fs []appcontracts.EnrichedFinding
	for _, c := range []string{"CTL.X.A.001", "CTL.X.B.001", "CTL.X.C.001", "CTL.X.D.001", "CTL.X.E.001"} {
		fs = append(fs,
			indeterminate(c, "role/one", policy.SeverityLow, "f"),
			indeterminate(c, "role/two", policy.SeverityLow, "f"),
		)
	}
	out := renderIndeterminate(t, false, fs...)

	shown := 0
	for _, c := range []string{"A.001", "B.001", "C.001", "D.001", "E.001"} {
		if strings.Contains(out, c) {
			shown++
		}
	}
	if shown != maxIndeterminateDisplay {
		t.Errorf("default view shows %d controls, want %d:\n%s", shown, maxIndeterminateDisplay, out)
	}
	if !strings.Contains(out, "... and 2 more controls") {
		t.Errorf("overflow line must count remaining controls:\n%s", out)
	}
}
