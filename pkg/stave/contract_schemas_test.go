package stave_test

import (
	"testing"

	"github.com/sufield/stave/pkg/stave"
)

// ContractSchemas lists every wire-format schema version for
// `stave-collect contract schemas`; the data group must include the
// observation and control versions the loaders accept.
func TestContractSchemas_ListsDataContracts(t *testing.T) {
	groups := stave.ContractSchemas()
	if len(groups) != 4 || groups[0].Name != "Data Contracts" {
		t.Fatalf("groups = %+v", groups)
	}
	want := map[string]string{"observation": stave.ObservationSchemaVersion, "control": stave.ControlSchemaVersion}
	for _, e := range groups[0].Entries {
		if v, ok := want[e.Name]; ok && v != e.Schema {
			t.Errorf("%s = %q, want %q", e.Name, e.Schema, v)
		}
		delete(want, e.Name)
	}
	if len(want) > 0 {
		t.Errorf("missing data contracts: %v", want)
	}
}
