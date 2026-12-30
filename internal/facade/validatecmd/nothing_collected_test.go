package validatecmd

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/sufield/stave/internal/core/controlcheck"
	policy "github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/internal/core/kernel"
	"github.com/sufield/stave/internal/core/predicate"
)

// nothingCollected lists the controls whose answer is right although the
// snapshot has only the resource itself. One line each: the control, the
// verdict, and why.
const nothingCollected = "testdata/nothing_collected.txt"

// A resource with only its type, vendor and kind says nothing about its
// settings. So every control must be undecided on it: a finding is a false
// alarm, and a pass hides that nothing was checked.
func TestNothingCollectedIsUndecided(t *testing.T) {
	lk, err := checkLookups()
	if err != nil {
		t.Fatal(err)
	}
	controls, err := builtinCatalog()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(nothingCollected)
	if err != nil {
		t.Fatal(err)
	}
	listed := map[string]string{} // "ID VERDICT" -> reason
	for line := range strings.Lines(string(raw)) {
		f := strings.SplitN(strings.TrimSpace(line), " ", 3)
		if len(f) != 3 {
			t.Fatalf("%s: %q: want a control, a verdict and a reason", nothingCollected, line)
		}
		listed[f[0]+" "+f[1]] = f[2]
	}

	used, checked := map[string]bool{}, 0
	for i := range controls {
		ctl := &controls[i]
		for _, assetType := range ctl.ApplicableAssetTypes {
			checked++
			got, err := lk.Verdict(ctl, policy.ControlTest{Asset: policy.TestAsset{
				AssetType: string(assetType), Vendor: vendorOf(ctl, string(assetType)), Properties: onlyKinds(ctl),
			}})
			if err != nil {
				t.Errorf("%s on %s: %v", ctl.ID, assetType, err)
				continue
			}
			if got == controlcheck.Inconclusive {
				continue
			}
			key := fmt.Sprintf("%s %s", ctl.ID, got)
			used[key] = true
			if listed[key] == "" {
				t.Errorf("%s gives %s on a %s of which nothing was collected, want %s. Correct its condition, or add it to %s with a reason", ctl.ID, got, assetType, controlcheck.Inconclusive, nothingCollected)
			}
		}
	}
	if checked == 0 {
		t.Fatal("no control was checked")
	}
	for key := range listed {
		if !used[key] {
			t.Errorf("%s: %s is no longer needed. Remove it", nothingCollected, key)
		}
	}
}

// vendorOf returns a vendor that the control applies to.
func vendorOf(ctl *policy.ControlDefinition, assetType string) string {
	prefix, _, _ := strings.Cut(assetType, "_")
	for _, vendor := range []string{prefix, "aws"} {
		if kernel.AppliesToVendor(ctl.ScopeTags, kernel.Vendor(vendor)) {
			return vendor
		}
	}
	return string(ctl.ScopeTags[0])
}

// onlyKinds returns the properties that say what the resource is: each kind
// that the control asks for, and nothing else.
func onlyKinds(ctl *policy.ControlDefinition) map[string]any {
	props := map[string]any{}
	for i := range ctl.UnsafePredicate.All {
		r := ctl.UnsafePredicate.All[i]
		path, ok := strings.CutPrefix(r.Field.String(), "properties.")
		if !ok || !strings.HasSuffix(path, ".kind") {
			continue
		}
		value := r.Value.Raw()
		if list, isList := value.([]any); isList && r.Op == predicate.OpIn {
			value = list[0]
		} else if r.Op != predicate.OpEq {
			continue
		}
		keys, m := strings.Split(path, "."), props
		for _, k := range keys[:len(keys)-1] {
			next, _ := m[k].(map[string]any)
			if next == nil {
				next = map[string]any{}
				m[k] = next
			}
			m = next
		}
		m[keys[len(keys)-1]] = value
	}
	return props
}
