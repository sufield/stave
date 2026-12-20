package engine

import (
	"fmt"
	"strings"
	"testing"

	"github.com/sufield/stave/internal/core/evaluation"
)

// Every exposed prefix must reach the report. Findings share the
// control+asset finding ID, and the collector keeps one finding per ID,
// so one finding per prefix silently dropped all but the first.
func TestExposure_MultipleExposedPrefixesAreAllReported(t *testing.T) {
	ctl := exposureControl("CTL.EXP.MULTI.001", []string{"a/", "b/"}, nil)
	tl := exposureLifecycle(t, map[string]any{"storage": map[string]any{"prefix_exposure": map[string]any{
		"has_resource_evidence": true,
		"resource_read_all":     true,
	}}})

	row, findings := EvaluatePrefixExposureForRow(tl, ctl)
	if row.Verdict != evaluation.VerdictViolation {
		t.Fatalf("verdict = %s, want VIOLATION", row.Verdict)
	}
	if len(findings) != 1 {
		t.Fatalf("findings = %d, want 1 (one finding per control+asset, carrying every prefix)", len(findings))
	}
	f := findings[0]
	var prefixes []string
	for _, m := range f.Evidence.Misconfigurations {
		if m.Property.String() == propProtectedPrefix {
			prefixes = append(prefixes, fmt.Sprint(m.ActualValue))
		}
	}
	for _, want := range []string{"a/", "b/"} {
		found := false
		for _, p := range prefixes {
			if strings.Contains(p, want) {
				found = true
			}
		}
		if !found {
			t.Errorf("prefix %q missing from finding evidence (got %v)", want, prefixes)
		}
	}
}
