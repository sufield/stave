package schemas

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

// normalName spells an asset type's words in one way, so that two names for
// one resource become equal.
func normalName(assetType string) string {
	words := strings.Split(assetType, "_")
	for i, w := range words {
		switch w {
		case "org":
			words[i] = "organization"
		case "config":
			words[i] = "configuration"
		}
	}
	return strings.Join(words, "_")
}

// sameNames returns the pairs of types that differ only in org for
// organization or config for configuration.
func sameNames(types []string) []string {
	first := map[string]string{}
	var out []string
	for _, t := range types {
		n := normalName(t)
		if other, ok := first[n]; ok {
			out = append(out, other+" and "+t)
			continue
		}
		first[n] = t
	}
	return out
}

func TestAssetTypesAreNamedOnce(t *testing.T) {
	list := assetTypeList()
	if len(list.Types) == 0 {
		t.Fatal("asset-types.json lists no types")
	}
	for _, pair := range sameNames(AssetTypes()) {
		t.Errorf("asset-types.json: %s are one resource. Keep one name", pair)
	}
	for typ, words := range list.TestTypes {
		if strings.TrimSpace(words) == "" {
			t.Errorf("asset-types.json: say in a few words what resource %s is", typ)
		}
	}
	for typ, e := range list.Types {
		if strings.TrimSpace(e.Is) == "" {
			t.Errorf("asset-types.json: say in a few words what resource %s is", typ)
		}
		for field, values := range e.Kinds {
			if len(values) == 0 {
				t.Errorf("asset-types.json: %s has no value for %s", typ, field)
			}
			for v, reason := range values {
				if v == "" || len(values) > 1 && strings.TrimSpace(reason) == "" {
					t.Errorf("asset-types.json: %s allows several values for %s. Say what %q stands for", typ, field, v)
				}
			}
		}
	}
	for typ := range list.TestTypes {
		if _, ok := list.Types[typ]; ok {
			t.Errorf("asset-types.json: %s is in types and in test_types", typ)
		}
	}
	if key := repeatedKey(assetTypesJSON); key != "" {
		t.Errorf("asset-types.json has %s twice in one place: only the last one would count", key)
	}
}

// repeatedKey returns a key that one object in data has twice, or "".
func repeatedKey(data []byte) string {
	dec := json.NewDecoder(bytes.NewReader(data))
	var object func() string
	object = func() string {
		seen := map[string]bool{}
		for dec.More() {
			key, _ := dec.Token()
			k, _ := key.(string)
			if seen[k] {
				return k
			}
			seen[k] = true
			if v, _ := dec.Token(); v == json.Delim('{') {
				if r := object(); r != "" {
					return r
				}
			}
		}
		_, _ = dec.Token() // the closing brace
		return ""
	}
	_, _ = dec.Token() // the opening brace
	return object()
}

func TestRepeatedKey(t *testing.T) {
	if got := repeatedKey([]byte(`{"a":{"x":"1"},"b":{"x":"1","x":"2"}}`)); got != "x" {
		t.Errorf("got %q, want x", got)
	}
	if got := repeatedKey([]byte(`{"a":{"x":"1"},"b":{"x":"1"}}`)); got != "" {
		t.Errorf("got %q, want none", got)
	}
}

func TestSameNames(t *testing.T) {
	got := sameNames([]string{"aws_config_org", "aws_config_organization", "aws_inspector2_config", "aws_inspector2_configuration", "aws_vpc", "aws_vpc_subnet"})
	want := []string{"aws_config_org and aws_config_organization", "aws_inspector2_config and aws_inspector2_configuration"}
	if !slices.Equal(got, want) {
		t.Errorf("%q, want %q", got, want)
	}
}
