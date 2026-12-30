package architecture_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	policy "github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/internal/schemas"
)

const (
	assetTypesFile = "internal/schemas/asset-types.json"
	assetSchemaDir = "observation/v1/asset-types"
)

// asset-types.json is kept by hand. The schemas are generated from the
// controls, so without it a misspelled type gets a schema and looks right.
func TestAssetTypesAreListed(t *testing.T) {
	controls, _ := loadCatalog(t)
	catalog, inTests := map[string]string{}, map[string]string{} // type -> where it is used
	wrongKinds := map[string]string{}                            // what is wrong -> where
	for i := range controls {
		id := string(controls[i].ID)
		for _, typ := range controls[i].ApplicableAssetTypes {
			catalog[string(typ)] = id
		}
		for _, tc := range controls[i].Tests {
			inTests[tc.Asset.AssetType] = "a test of " + id
			addWrongKinds(tc.Asset.AssetType, tc.Asset.Properties, "a test of "+id, wrongKinds)
		}
	}
	for _, dir := range []string{"testdata", "internal", "examples", "cmd", "pkg", "formal"} {
		if _, err := os.Stat(filepath.Join("..", dir)); dir == "formal" && errors.Is(err, fs.ErrNotExist) {
			continue // make sync leaves it out of the public repo
		}
		addSnapshotTypes(t, filepath.Join("..", dir), inTests, wrongKinds)
	}

	for _, wrong := range slices.Sorted(maps.Keys(wrongKinds)) {
		if strings.Contains(wrongKinds[wrong], "cmd/stave/testdata/sanitize/") {
			continue // wrong on purpose, to fill unlisted_kinds in the report
		}
		t.Errorf("%s: %s. Correct it, or add the kind to %s with what it stands for", wrongKinds[wrong], wrong, assetTypesFile)
	}

	list := schemas.AssetTypes()
	for typ, id := range catalog {
		if !slices.Contains(list, typ) {
			t.Errorf("%s lists %s, which isn't in types in %s. Correct the name, or add the type if it is a new resource", id, typ, assetTypesFile)
		}
	}
	entries, err := fs.ReadDir(schemas.FS, assetSchemaDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if typ := strings.TrimSuffix(e.Name(), ".schema.json"); !slices.Contains(list, typ) {
			t.Errorf("%s/%s: its type isn't in types in %s. Remove the schema, or add the type", assetSchemaDir, e.Name(), assetTypesFile)
		}
	}
	for _, typ := range list {
		if catalog[typ] == "" {
			t.Errorf("no control applies to %s. Remove it from types in %s", typ, assetTypesFile)
		}
	}

	testOnly := schemas.TestAssetTypes()
	for _, typ := range slices.Sorted(maps.Keys(inTests)) {
		if !slices.Contains(list, typ) && !slices.Contains(testOnly, typ) {
			t.Errorf("%s uses %s, which isn't in %s. Correct the name", inTests[typ], typ, assetTypesFile)
		}
	}
	for _, typ := range testOnly {
		if inTests[typ] == "" {
			t.Errorf("no test data uses %s. Remove it from test_types in %s", typ, assetTypesFile)
		}
	}
}

// The kinds in asset-types.json that no control asks for are left over from a
// control that is gone. One value of several may be there for the data only.
func TestAssetKindsAreAskedFor(t *testing.T) {
	controls, _ := loadCatalog(t)
	asked := map[string][]string{} // type and kind field -> values
	for i := range controls {
		controls[i].UnsafePredicate.Walk(func(r policy.PredicateRule) {
			field := strings.TrimPrefix(r.Field.String(), "properties.")
			if !strings.HasSuffix(field, ".kind") {
				return
			}
			for _, typ := range controls[i].ApplicableAssetTypes {
				key := string(typ) + " " + field
				switch v := r.Value.Raw().(type) {
				case string:
					asked[key] = append(asked[key], v)
				case []any:
					for _, e := range v {
						s, _ := e.(string)
						asked[key] = append(asked[key], s)
					}
				}
			}
		})
	}
	if len(asked) == 0 {
		t.Fatal("no control asks for a kind")
	}
	for _, typ := range schemas.AssetTypes() {
		for field, values := range schemas.AssetKinds(typ) {
			if !slices.ContainsFunc(values, func(v string) bool { return slices.Contains(asked[typ+" "+field], v) }) {
				t.Errorf("no control asks for %s %s of %s. Remove it from %s", field, strings.Join(values, " or "), typ, assetTypesFile)
			}
		}
	}
}

// addSnapshotTypes adds the types of the assets in every JSON file under root,
// and their kinds that the list doesn't allow.
func addSnapshotTypes(t *testing.T, root string, types, wrongKinds map[string]string) {
	t.Helper()
	files := 0
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && (d.Name() == "out" || d.Name() == "asset-types") {
			return fs.SkipDir // what a run of an example wrote, and the schemas
		}
		if filepath.Ext(path) != ".json" || d.IsDir() {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		var doc any
		if json.Unmarshal(data, &doc) != nil {
			return nil // broken on purpose, or not one JSON document
		}
		files++
		addAssetTypes(doc, path, types, wrongKinds)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if files == 0 {
		t.Fatalf("no JSON file in %s", root)
	}
}

// addAssetTypes finds the assets in a JSON value: objects with an id, a type
// and properties.
func addAssetTypes(v any, path string, types, wrongKinds map[string]string) {
	switch v := v.(type) {
	case map[string]any:
		_, hasID := v["id"].(string)
		typ, hasType := v["type"].(string)
		if props, ok := v["properties"].(map[string]any); ok && hasID && hasType {
			types[typ] = path
			addWrongKinds(typ, props, path, wrongKinds)
			return
		}
		for _, x := range v {
			addAssetTypes(x, path, types, wrongKinds)
		}
	case []any:
		for _, x := range v {
			addAssetTypes(x, path, types, wrongKinds)
		}
	}
}

// addWrongKinds adds the kinds of an asset that the list doesn't allow.
func addWrongKinds(typ string, props map[string]any, where string, wrong map[string]string) {
	for field, allowed := range schemas.AssetKinds(typ) {
		var v any = props
		for _, part := range strings.Split(field, ".") {
			m, _ := v.(map[string]any)
			v = m[part]
		}
		if v == nil {
			continue
		}
		if kind, _ := v.(string); !slices.Contains(allowed, kind) {
			wrong[fmt.Sprintf("%s has %s %v, the list has %s", typ, field, v, strings.Join(allowed, " or "))] = where
		}
	}
}

// The Steampipe mappings write the kinds that the controls ask for.
func TestSteampipeMappingsWriteListedKinds(t *testing.T) {
	files, err := filepath.Glob("../internal/contracts/steampipe/*.yaml")
	if err != nil || len(files) == 0 {
		t.Fatalf("no mappings: %v", err)
	}
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var m struct {
			AssetType  string `yaml:"asset_type"`
			Operations []struct{ Kind, Path, Value string }
		}
		if err := yaml.Unmarshal(data, &m); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		if m.AssetType == "" || len(m.Operations) == 0 {
			t.Fatalf("%s: no asset_type or operations", f)
		}
		for _, op := range m.Operations {
			allowed := schemas.AssetKinds(m.AssetType)[strings.TrimPrefix(op.Path, "properties.")]
			if op.Kind == "static" && len(allowed) > 0 && !slices.Contains(allowed, op.Value) {
				t.Errorf("%s writes %s %s, the list has %s", f, op.Path, op.Value, strings.Join(allowed, " or "))
			}
		}
	}
}
