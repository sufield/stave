package eval

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// Graph findings must come out in the same order on every run. The loop
// used to range over a map, whose order Go randomises.
func TestIngestGraphFindings_StableOrder(t *testing.T) {
	dir := t.TempDir()
	for relation, spec := range graphChainRegistry {
		row := ""
		for i := range max(spec.Columns, 1) {
			if i > 0 {
				row += "\t"
			}
			row += "c"
		}
		if err := os.WriteFile(filepath.Join(dir, relation+".csv"), []byte(row+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	order := func() []string {
		t.Helper()
		got, err := ingestGraphFindings(dir)
		if err != nil {
			t.Fatal(err)
		}
		ids := make([]string, len(got))
		for i, f := range got {
			ids[i] = string(f.ChainID)
		}
		return ids
	}
	first := order()
	if len(first) != len(graphChainRegistry) {
		t.Fatalf("got %d findings, want %d", len(first), len(graphChainRegistry))
	}
	for range 20 {
		if got := order(); !slices.Equal(got, first) {
			t.Fatalf("order changed between runs:\n%v\n%v", first, got)
		}
	}
}
