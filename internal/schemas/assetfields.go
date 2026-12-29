package schemas

import (
	"encoding/json"
	"io/fs"
	"slices"
	"strings"
	"sync"
)

var assetSchemas sync.Map // asset type -> map[string]any (nil when absent)

func assetSchema(assetType string) map[string]any {
	if s, ok := assetSchemas.Load(assetType); ok {
		m, _ := s.(map[string]any)
		return m
	}
	var s map[string]any
	if raw, err := fs.ReadFile(FS, "observation/v1/asset-types/"+assetType+".schema.json"); err == nil {
		if json.Unmarshal(raw, &s) != nil {
			s = nil
		}
	}
	assetSchemas.Store(assetType, s)
	return s
}

// AssetField looks up field, a dotted path under an asset's properties, in
// the asset type's observation schema. known is false when the asset type
// has no schema; declared is false when the schema does not declare the
// path; typ is the one non-null JSON type declared for it ("" when there is
// none or more than one).
func AssetField(assetType, field string) (typ string, declared, known bool) {
	root := assetSchema(assetType)
	if root == nil {
		return "", false, false
	}
	node := lookup(root, root, strings.Split(field, "."))
	if node == nil {
		return "", false, true
	}
	return jsonType(node["type"]), true, true
}

// AssetTypes lists every asset type that has a schema, sorted.
func AssetTypes() []string {
	entries, err := fs.ReadDir(FS, "observation/v1/asset-types")
	if err != nil {
		return nil // embedded, so it can't fail
	}
	out := make([]string, len(entries))
	for i, e := range entries {
		out[i] = strings.TrimSuffix(e.Name(), ".schema.json")
	}
	return out
}

// AssetFieldPaths lists every leaf path the asset type's schema declares.
func AssetFieldPaths(assetType string) []string {
	root := assetSchema(assetType)
	var out []string
	var walk func(node map[string]any, prefix string, depth int)
	walk = func(node map[string]any, prefix string, depth int) {
		if depth > 32 {
			return
		}
		if ref, ok := node["$ref"].(string); ok && strings.HasPrefix(ref, "#/") {
			if t := resolve(root, ref); t != nil {
				walk(t, prefix, depth+1)
			}
		}
		props, _ := node["properties"].(map[string]any)
		if len(props) == 0 && prefix != "" {
			out = append(out, prefix)
		}
		for k, v := range props {
			if m, ok := v.(map[string]any); ok {
				walk(m, strings.TrimPrefix(prefix+"."+k, "."), depth+1)
			}
		}
	}
	if root != nil {
		walk(root, "", 0)
	}
	slices.Sort(out)
	return out
}

func jsonType(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case []any:
		var found string
		for _, e := range t {
			if s, _ := e.(string); s != "" && s != "null" {
				if found != "" {
					return ""
				}
				found = s
			}
		}
		return found
	}
	return ""
}

// lookup returns the schema node declared for path under node's
// properties, following local $refs and any allOf/anyOf/oneOf branch.
func lookup(root, node map[string]any, path []string) map[string]any {
	if len(path) == 0 {
		return node
	}
	if ref, ok := node["$ref"].(string); ok && strings.HasPrefix(ref, "#/") {
		if target := resolve(root, ref); target != nil {
			if n := lookup(root, target, path); n != nil {
				return n
			}
		}
	}
	for _, k := range []string{"allOf", "anyOf", "oneOf"} {
		if list, ok := node[k].([]any); ok {
			for _, b := range list {
				if m, ok := b.(map[string]any); ok {
					if n := lookup(root, m, path); n != nil {
						return n
					}
				}
			}
		}
	}
	if items, ok := node["items"].(map[string]any); ok {
		if n := lookup(root, items, path); n != nil {
			return n
		}
	}
	props, _ := node["properties"].(map[string]any)
	child, ok := props[path[0]].(map[string]any)
	if !ok {
		return nil
	}
	return lookup(root, child, path[1:])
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
