package architecture_test

import (
	"errors"
	"io/fs"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/sufield/stave/internal/core/controlcheck"
	"github.com/sufield/stave/internal/facade/validatecmd"
)

// baselinePath lists the built-in catalog's known violations of the
// control checks (internal/core/controlcheck), one sorted
// RULE_ID<TAB>subject<TAB>detail row each. It can only shrink: a new
// violation fails the gate, and so does a listed one that no longer
// occurs, so a fix must also delete its row. Do not add rows to make
// the gate pass; fix the control, the test or the contract instead.
const baselinePath = "testdata/control_violations.txt"

func TestCatalogControlChecks(t *testing.T) {
	findings, err := validatecmd.CatalogFindings()
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range findings {
		got = append(got, controlcheck.Row(f))
	}
	slices.Sort(got)
	got = slices.Compact(got)

	raw, err := os.ReadFile(baselinePath)
	if errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("%s is missing; it would contain:\n%s", baselinePath, strings.Join(got, "\n"))
	}
	if err != nil {
		t.Fatal(err)
	}
	var baseline []string
	for line := range strings.SplitSeq(strings.TrimRight(string(raw), "\n"), "\n") {
		if line != "" {
			baseline = append(baseline, line)
		}
	}
	if !slices.IsSorted(baseline) {
		t.Errorf("%s is not sorted", baselinePath)
	}
	for _, row := range got {
		if !slices.Contains(baseline, row) {
			t.Errorf("new violation (fix it; do not add it to %s): %s", baselinePath, row)
		}
	}
	for _, row := range baseline {
		if !slices.Contains(got, row) {
			t.Errorf("fixed, remove this row from %s: %s", baselinePath, row)
		}
	}
}
