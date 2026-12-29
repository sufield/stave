package schemas_test

import (
	"fmt"
	"io/fs"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/sufield/stave/internal/controls"
)

const splitKindsFile = "testdata/split_kinds.txt"

// Controls that require the same kind describe the same resource, so they must
// list the same asset types. If they don't, an asset of one type never reaches
// the controls that list the other, and nothing says so.
//
// splitKindsFile lists the known exceptions, one kind per line. It may only
// shrink: fix the controls instead of adding a line.
func TestControlsOfOneKindListTheSameAssetTypes(t *testing.T) {
	raw, err := os.ReadFile(splitKindsFile)
	if err != nil {
		t.Fatal(err)
	}
	known := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if !slices.IsSorted(known) || len(slices.Compact(slices.Clone(known))) != len(known) {
		t.Errorf("%s must be sorted, without duplicates", splitKindsFile)
	}
	split := splitKinds(t)
	for _, kind := range slices.Sorted(maps.Keys(split)) {
		if !slices.Contains(known, kind) {
			t.Errorf("controls that require %s must list the same applicable_asset_types, but they list:\n%s", kind, split[kind])
		}
	}
	for _, kind := range known {
		if _, ok := split[kind]; !ok {
			t.Errorf("%s: remove the line %q, its controls list the same asset types now", splitKindsFile, kind)
		}
	}
}

// splitKinds returns the kinds ("field = value") whose controls list different
// sets of asset types, with one line per set that names its controls.
func splitKinds(t *testing.T) map[string]string {
	t.Helper()
	groups := map[string]map[string][]string{} // kind -> asset types -> control IDs
	err := fs.WalkDir(controls.FS, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".yaml") {
			return err
		}
		raw, err := fs.ReadFile(controls.FS, path)
		if err != nil {
			return err
		}
		var c struct {
			ID         string   `yaml:"id"`
			AssetTypes []string `yaml:"applicable_asset_types"`
			Predicate  struct {
				All []struct {
					Field string `yaml:"field"`
					Op    string `yaml:"op"`
					Value any    `yaml:"value"`
				} `yaml:"all"`
			} `yaml:"unsafe_predicate"`
		}
		if yaml.Unmarshal(raw, &c) != nil || c.ID == "" {
			return nil // not a control (families, overrides)
		}
		slices.Sort(c.AssetTypes)
		types := strings.Join(slices.Compact(c.AssetTypes), ", ")
		if types == "" {
			types = "(every type)"
		}
		for _, r := range c.Predicate.All {
			if r.Op != "eq" || !strings.HasSuffix(r.Field, ".kind") {
				continue
			}
			kind := fmt.Sprintf("%s = %v", r.Field, r.Value)
			if groups[kind] == nil {
				groups[kind] = map[string][]string{}
			}
			groups[kind][types] = append(groups[kind][types], c.ID)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for kind, byTypes := range groups {
		if len(byTypes) < 2 {
			continue
		}
		var lines []string
		for _, types := range slices.Sorted(maps.Keys(byTypes)) {
			slices.Sort(byTypes[types])
			lines = append(lines, "  "+types+": "+strings.Join(byTypes[types], ", "))
		}
		out[kind] = strings.Join(lines, "\n")
	}
	return out
}
