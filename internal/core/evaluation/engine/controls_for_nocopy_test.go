package engine

import (
	"testing"

	policy "github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/internal/core/kernel"
)

// controlsFor runs once per asset per snapshot. Returning copies of the
// ~800-byte ControlDefinition structs allocated gigabytes on large runs
// (2,662 controls x 3,000 assets: 9.2 GB per snapshot) before any real
// work. It must return pointers into the caller's slice.
func TestControlVendorIndex_ReturnsPointersNotCopies(t *testing.T) {
	all := []policy.ControlDefinition{
		{ID: "CTL.NC.001", ScopeTags: []kernel.ScopeTag{"aws"}},
		{ID: "CTL.NC.002", ScopeTags: []kernel.ScopeTag{"m365"}},
	}
	idx := buildControlVendorIndex(all)
	for range 2 { // cold and cached path
		got := idx.controlsFor("aws", all)
		if len(got) != 1 || got[0] != &all[0] {
			t.Fatalf("controlsFor must return &all[0], got %v", got)
		}
	}
}

// The returned slice is the caller's: reordering it must not corrupt the
// cache the next asset reads.
func TestControlVendorIndex_ReturnedSliceIsIndependent(t *testing.T) {
	all := []policy.ControlDefinition{
		{ID: "CTL.NC.010", ScopeTags: []kernel.ScopeTag{"aws"}},
		{ID: "CTL.NC.011", ScopeTags: []kernel.ScopeTag{"aws"}},
	}
	idx := buildControlVendorIndex(all)
	first := idx.controlsFor("aws", all)
	first[0], first[1] = first[1], first[0]
	first = append(first[:0], nil)
	second := idx.controlsFor("aws", all)
	if len(second) != 2 || second[0].ID != "CTL.NC.010" || second[1].ID != "CTL.NC.011" {
		t.Fatalf("cache corrupted by caller edits: %v", second)
	}
}
