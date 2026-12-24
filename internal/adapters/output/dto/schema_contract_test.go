package dto

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/sufield/stave/internal/schemas"
)

// TestOutputSchemaDeclaresEveryField is the out.v0.1 contract test: every
// JSON path ResultDTO can emit must be declared in the published output
// schema (findings reuse finding.v1 by $ref). A new DTO field fails here
// until the schema describes it, so downstream tools can build on the
// schema alone. The schema still accepts unknown fields, so old readers do
// not break on newer files.
func TestOutputSchemaDeclaresEveryField(t *testing.T) {
	docs := map[string]map[string]any{
		"output":                      loadSchema(t, "output/v1/output.schema.json"),
		"urn:stave:schema:finding:v1": loadSchema(t, "finding/v1/finding.schema.json"),
	}
	var paths []string
	emittedPaths(reflect.TypeOf(ResultDTO{}), "", &paths, 0)
	if len(paths) < 100 {
		t.Fatalf("walked only %d paths; the walker is broken", len(paths))
	}
	var missing []string
	for _, p := range paths {
		if !declared(docs, p) {
			missing = append(missing, p)
		}
	}
	if len(missing) > 0 {
		t.Fatalf("%d emitted path(s) are not declared in internal/schemas/output/v1/output.schema.json "+
			"(or finding/v1 for findings); declare and describe them:\n  %s",
			len(missing), strings.Join(missing, "\n  "))
	}
}

func loadSchema(t *testing.T, path string) map[string]any {
	t.Helper()
	raw, err := schemas.FS.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return doc
}

var jsonMarshaler = reflect.TypeFor[json.Marshaler]()

// emittedPaths lists JSON paths like /chain_findings[]/finding_id. Types
// with their own MarshalJSON, time.Time and raw JSON are leaves.
func emittedPaths(t reflect.Type, path string, out *[]string, depth int) {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if depth > 12 || t.Implements(jsonMarshaler) || reflect.PointerTo(t).Implements(jsonMarshaler) {
		return
	}
	switch t.Kind() {
	case reflect.Slice, reflect.Array:
		if t.Elem().Kind() != reflect.Uint8 {
			emittedPaths(t.Elem(), path+"[]", out, depth+1)
		}
	case reflect.Map:
		emittedPaths(t.Elem(), path+"{}", out, depth+1)
	case reflect.Struct:
		if t.PkgPath() == "time" {
			return
		}
		for i := range t.NumField() {
			f := t.Field(i)
			name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
			if !f.IsExported() || name == "-" {
				continue
			}
			if f.Anonymous && name == "" {
				emittedPaths(f.Type, path, out, depth+1)
				continue
			}
			if name == "" {
				name = f.Name
			}
			*out = append(*out, path+"/"+name)
			emittedPaths(f.Type, path+"/"+name, out, depth+1)
		}
	}
}

type schemaNode struct {
	node map[string]any
	root string // key in docs that local "#/" refs resolve against
}

// declared reports whether every segment of path resolves in the schema.
func declared(docs map[string]map[string]any, path string) bool {
	nodes := expand(docs, schemaNode{docs["output"], "output"})
	for _, seg := range splitPath(path) {
		var next []schemaNode
		for _, n := range nodes {
			var child any
			switch seg {
			case "[]":
				child = n.node["items"]
			case "{}":
				child = n.node["additionalProperties"]
			default:
				props, _ := n.node["properties"].(map[string]any)
				child = props[seg]
			}
			if c, ok := child.(map[string]any); ok {
				next = append(next, expand(docs, schemaNode{c, n.root})...)
			}
		}
		if len(next) == 0 {
			return false
		}
		nodes = next
	}
	return true
}

// expand resolves $ref and flattens oneOf/anyOf/allOf into candidate nodes.
func expand(docs map[string]map[string]any, n schemaNode) []schemaNode {
	if ref, ok := n.node["$ref"].(string); ok {
		base, frag, _ := strings.Cut(ref, "#")
		root := n.root
		if base != "" {
			root = base
		}
		cur, ok := any(docs[root]).(map[string]any)
		for part := range strings.SplitSeq(strings.TrimPrefix(frag, "/"), "/") {
			if part == "" || !ok {
				continue
			}
			cur, ok = cur[part].(map[string]any)
		}
		if !ok || cur == nil {
			return nil
		}
		n = schemaNode{cur, root}
	}
	out := []schemaNode{n}
	for _, k := range []string{"oneOf", "anyOf", "allOf"} {
		subs, _ := n.node[k].([]any)
		for _, s := range subs {
			if m, ok := s.(map[string]any); ok {
				out = append(out, expand(docs, schemaNode{m, n.root})...)
			}
		}
	}
	return out
}

func splitPath(p string) []string {
	var segs []string
	for p != "" {
		switch {
		case strings.HasPrefix(p, "[]"), strings.HasPrefix(p, "{}"):
			segs, p = append(segs, p[:2]), p[2:]
		case p[0] == '/':
			end := strings.IndexAny(p[1:], "/[{")
			if end < 0 {
				end = len(p) - 1
			}
			segs, p = append(segs, p[1:end+1]), p[end+1:]
		default:
			return slices.Concat(segs, []string{p})
		}
	}
	return segs
}
