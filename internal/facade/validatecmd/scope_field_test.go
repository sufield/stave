package validatecmd

import (
	"strings"
	"testing"

	ctlyaml "github.com/sufield/stave/internal/adapters/controls/yaml"
	"github.com/sufield/stave/internal/chaindata"
	"github.com/sufield/stave/internal/collectorcontract"
	"github.com/sufield/stave/internal/core/asset"
	"github.com/sufield/stave/internal/core/capabilities"
)

// A chain joins resources by the value of its scope_field, so lint must accept
// what collectors put there: an ARN or an ID.
func TestLintAcceptsEveryScopeField(t *testing.T) {
	chains, err := ctlyaml.LoadChainsFS(chaindata.FS, "embedded", capabilities.Builtin())
	if err != nil {
		t.Fatal(err)
	}
	contract, err := collectorcontract.Load()
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for i := range chains {
		field := strings.TrimPrefix(chains[i].ScopeField, "properties.")
		if field == "" {
			continue
		}
		checked++
		for _, value := range []string{"arn:aws:s3:::example", "vpc-0abc"} {
			props := map[string]any{field: value} // the contract check reads a flat key too
			snaps := []asset.Snapshot{{Assets: []asset.Asset{{ID: "a", Properties: props}}}}
			for _, v := range collectorcontract.ValidateSnapshots(snaps, contract, collectorcontract.Lookups{}).Violations {
				if v.Field == field {
					t.Errorf("chain %s: lint rejects %s = %q: %s", chains[i].ID, field, value, v.FixHint)
				}
			}
		}
	}
	if checked == 0 {
		t.Fatal("no built-in chain has a scope_field")
	}
}
