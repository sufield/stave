package cache

import (
	"testing"

	policy "github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/internal/core/evaluation"
	"github.com/sufield/stave/internal/core/predicate"
)

// A misconfiguration's OR-group (DisjunctionID) and Category are json:"-".
// A cache hit must still carry them: without DisjunctionID, a finding
// whose absent field sits in an already-satisfied `any` block is reported
// as indeterminate and lists that field as missing, so a second run of
// the same input disagreed with the first.
func TestCache_KeepsMisconfigurationGroupAndCategory(t *testing.T) {
	withMisconfigs := func() evaluation.Finding {
		return evaluation.Finding{
			ControlID: "CTL.S3.CORS.001",
			AssetID:   "bucket",
			Evidence: evaluation.Evidence{Misconfigurations: []policy.Misconfiguration{
				{Property: predicate.NewFieldPath("storage.cors.configured"), FieldAbsent: true, Operator: predicate.OpEq, UnsafeValue: true},
				{Property: predicate.NewFieldPath("storage.tags.cors_wildcard_intended"), FieldAbsent: true, Operator: predicate.OpMissing, UnsafeValue: true, DisjunctionID: 1},
				{Property: predicate.NewFieldPath("storage.tags.cors_wildcard_intended"), FieldAbsent: true, Operator: predicate.OpNe, UnsafeValue: "true", DisjunctionID: 1},
				{Property: predicate.NewFieldPath("identity.admin_via_identity"), Operator: predicate.OpEq, ActualValue: true, UnsafeValue: true, Category: policy.CategoryIdentity},
			}},
		}
	}
	want := &evaluation.ComplianceReport{
		Findings:              []evaluation.Finding{withMisconfigs()},
		IndeterminateFindings: []evaluation.Finding{withMisconfigs()},
		MarkerFindings:        []evaluation.Finding{{ControlID: "CTL.NONE.001", AssetID: "other"}, withMisconfigs()},
	}
	wantMissing := want.IndeterminateFindings[0].MissingFields()

	c := New(t.TempDir())
	if err := c.Persist(sampleKey(), want); err != nil {
		t.Fatalf("persist: %v", err)
	}
	got, ok := c.Load(sampleKey())
	if !ok {
		t.Fatal("load should hit")
	}

	lists := map[string][2][]evaluation.Finding{
		"findings":      {want.Findings, got.Findings},
		"indeterminate": {want.IndeterminateFindings, got.IndeterminateFindings},
		"marker":        {want.MarkerFindings, got.MarkerFindings},
	}
	for name, pair := range lists {
		for i := range pair[0] {
			w, g := pair[0][i].Evidence.Misconfigurations, pair[1][i].Evidence.Misconfigurations
			if len(w) != len(g) {
				t.Fatalf("%s[%d]: %d misconfigurations after load, want %d", name, i, len(g), len(w))
			}
			for j := range w {
				if g[j].DisjunctionID != w[j].DisjunctionID || g[j].Category != w[j].Category {
					t.Errorf("%s[%d].misconfig[%d]: got group %d category %d, want %d %d",
						name, i, j, g[j].DisjunctionID, g[j].Category, w[j].DisjunctionID, w[j].Category)
				}
			}
		}
	}
	if gotMissing := got.IndeterminateFindings[0].MissingFields(); len(gotMissing) != len(wantMissing) {
		t.Errorf("missing fields after a cache hit = %v, want %v", gotMissing, wantMissing)
	}
}
