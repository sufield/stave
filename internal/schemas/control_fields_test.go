package schemas_test

import (
	"encoding/json"
	"io/fs"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/sufield/stave/internal/controls"
	"github.com/sufield/stave/internal/schemas"
)

// Every field a control's predicate reads must be declared in the schema of
// each asset type it applies to, so a producer can learn the field and its
// type from the schema. Every asset type a control names must have a schema.
//
// The schemas are generated from the catalog: after adding or changing a
// control, regenerate them with
// go run ../stave-utils/genassetschemas/main.go -top 10000 -out <tmp dir>
// and copy the changed asset types into observation/v1/asset-types/.
func TestControlFieldsAreDeclared(t *testing.T) {
	for _, g := range undeclaredControlFields(t) {
		t.Errorf("undeclared field (declare it in the asset-type schema): %s", g)
	}
}

// undeclaredControlFields returns sorted "asset_type<TAB>field<TAB>control" lines.
func undeclaredControlFields(t *testing.T) []string {
	t.Helper()
	schemaFor := map[string]map[string]any{}
	loadSchema := func(assetType string) map[string]any {
		if s, ok := schemaFor[assetType]; ok {
			return s
		}
		raw, err := fs.ReadFile(schemas.FS, "observation/v1/asset-types/"+assetType+".schema.json")
		var s map[string]any
		if err == nil {
			if err := json.Unmarshal(raw, &s); err != nil {
				t.Fatalf("%s schema: %v", assetType, err)
			}
		}
		schemaFor[assetType] = s
		return s
	}

	var out []string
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
			Predicate  any      `yaml:"unsafe_predicate"`
		}
		if yaml.Unmarshal(raw, &c) != nil || c.ID == "" {
			return nil // not a control (families, overrides)
		}
		fields := predicateFields(c.Predicate, nil)
		for _, at := range c.AssetTypes {
			s := loadSchema(at)
			if s == nil {
				out = append(out, at+"\t(no asset-type schema)\t"+c.ID)
				continue
			}
			for _, f := range fields {
				if !declared(s, s, strings.Split(f, ".")) {
					out = append(out, at+"\t"+f+"\t"+c.ID)
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// predicateFields collects every "field" under properties.* in a predicate.
func predicateFields(n any, acc []string) []string {
	switch v := n.(type) {
	case map[string]any:
		if f, ok := v["field"].(string); ok && strings.HasPrefix(f, "properties.") {
			acc = append(acc, strings.TrimPrefix(f, "properties."))
		}
		for _, c := range v {
			acc = predicateFields(c, acc)
		}
	case []any:
		for _, c := range v {
			acc = predicateFields(c, acc)
		}
	}
	return acc
}

// declared reports whether path is declared under node's properties,
// following local $refs and any allOf/anyOf/oneOf branch.
func declared(root, node map[string]any, path []string) bool {
	if len(path) == 0 {
		return true
	}
	if ref, ok := node["$ref"].(string); ok && strings.HasPrefix(ref, "#/") {
		if target := resolve(root, ref); target != nil {
			return declared(root, target, path)
		}
	}
	for _, k := range []string{"allOf", "anyOf", "oneOf"} {
		if list, ok := node[k].([]any); ok {
			for _, b := range list {
				if m, ok := b.(map[string]any); ok && declared(root, m, path) {
					return true
				}
			}
		}
	}
	if items, ok := node["items"].(map[string]any); ok && declared(root, items, path) {
		return true
	}
	props, _ := node["properties"].(map[string]any)
	child, ok := props[path[0]].(map[string]any)
	return ok && declared(root, child, path[1:])
}

func resolve(root map[string]any, ref string) map[string]any {
	var cur any = root
	for _, p := range strings.Split(strings.TrimPrefix(ref, "#/"), "/") {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = m[p]
	}
	m, _ := cur.(map[string]any)
	return m
}
