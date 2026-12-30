package validatecmd

import (
	"encoding/json"
	"strings"
	"testing"

	stavecel "github.com/sufield/stave/internal/adapters/cel"
	"github.com/sufield/stave/internal/core/controlcheck"
	policy "github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/internal/schemas"
)

// No control may pass an asset because its kind isn't in the list: what a
// control finds with the right kind is undecided with a wrong one.
func TestWrongKindIsNeverAPass(t *testing.T) {
	ctls, err := builtinCatalog()
	if err != nil {
		t.Fatal(err)
	}
	eval, err := stavecel.NewPredicateEval()
	if err != nil {
		t.Fatal(err)
	}
	verdict := testVerdict(eval)
	checked := 0
	for i := range ctls {
		ctl := &ctls[i]
		var fields []string
		ctl.UnsafePredicate.Walk(func(r policy.PredicateRule) {
			if f := strings.TrimPrefix(r.Field.String(), "properties."); strings.HasSuffix(f, ".kind") {
				fields = append(fields, f)
			}
		})
		for _, tc := range ctl.Tests {
			if tc.Verdict != controlcheck.Violation {
				continue
			}
			changed := tc
			changed.Asset.Properties = clone(t, tc.Asset.Properties)
			wrong := false
			for _, f := range fields {
				if len(schemas.AssetKinds(tc.Asset.AssetType)[f]) > 0 {
					wrong = setKind(changed.Asset.Properties, strings.Split(f, "."), "wrong_kind") || wrong
				}
			}
			if !wrong {
				continue
			}
			checked++
			got, err := verdict(ctl, changed)
			if err != nil {
				t.Errorf("%s, %q: %v", ctl.ID, tc.Name, err)
			} else if got == controlcheck.Pass {
				t.Errorf("%s passes %q when the asset's kind isn't in the list", ctl.ID, tc.Name)
			}
		}
	}
	if checked < 1000 {
		t.Fatalf("only %d test cases have a kind", checked)
	}
}

func clone(t *testing.T, m map[string]any) map[string]any {
	t.Helper()
	data, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// setKind replaces a kind that is there.
func setKind(m map[string]any, path []string, kind string) bool {
	for _, p := range path[:len(path)-1] {
		next, ok := m[p].(map[string]any)
		if !ok {
			return false
		}
		m = next
	}
	last := path[len(path)-1]
	if _, ok := m[last].(string); !ok {
		return false
	}
	m[last] = kind
	return true
}
