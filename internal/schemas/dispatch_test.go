package schemas_test

import (
	"encoding/json"
	"io/fs"
	"slices"
	"strings"
	"testing"

	"github.com/sufield/stave/internal/schemas"
)

// Every asset-type schema must be dispatched from observation.schema.json.
// A schema that ships but is never dispatched validates nothing.
func TestObservationSchemaDispatchesEveryAssetType(t *testing.T) {
	const dir = "observation/v1/asset-types"
	entries, err := fs.ReadDir(schemas.FS, dir)
	if err != nil {
		t.Fatal(err)
	}
	var files []string
	for _, e := range entries {
		raw, err := fs.ReadFile(schemas.FS, dir+"/"+e.Name())
		if err != nil {
			t.Fatal(err)
		}
		var s struct {
			ID string `json:"$id"`
		}
		if err := json.Unmarshal(raw, &s); err != nil {
			t.Fatalf("%s: %v", e.Name(), err)
		}
		files = append(files, strings.TrimPrefix(s.ID, "urn:stave:schema:asset-type:"))
	}

	raw, err := fs.ReadFile(schemas.FS, "observation/v1/observation.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	var obs struct {
		Defs struct {
			Asset struct {
				AllOf []struct {
					If struct {
						Properties struct {
							Type struct {
								Const string `json:"const"`
							} `json:"type"`
						} `json:"properties"`
					} `json:"if"`
				} `json:"allOf"`
			} `json:"asset"`
		} `json:"$defs"`
	}
	if err := json.Unmarshal(raw, &obs); err != nil {
		t.Fatal(err)
	}
	var dispatched []string
	for _, b := range obs.Defs.Asset.AllOf {
		dispatched = append(dispatched, b.If.Properties.Type.Const)
	}

	slices.Sort(files)
	slices.Sort(dispatched)
	if !slices.Equal(files, dispatched) {
		for _, f := range files {
			if !slices.Contains(dispatched, f) {
				t.Errorf("asset-types/%s.schema.json is never dispatched", f)
			}
		}
		for _, d := range dispatched {
			if !slices.Contains(files, d) {
				t.Errorf("dispatch names %s, which has no schema file", d)
			}
		}
	}
}
