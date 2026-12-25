package yaml

import (
	"strconv"
	"strings"

	yamlv3 "go.yaml.in/yaml/v3"

	"github.com/sufield/stave/internal/core/controlcheck"
	"github.com/sufield/stave/internal/core/diag"
)

// Locate adds file, line and control_id to each finding. The line comes
// from re-reading the file as a yamlv3.Node and following the finding's path.
func Locate(data []byte, file string, findings []diag.Finding) []diag.Finding {
	var doc yamlv3.Node
	_ = yamlv3.Unmarshal(data, &doc) // an unparsable file leaves every line at 1
	var id string
	if root := docRoot(&doc); root != nil {
		if n := child(root, "id"); n != nil {
			id = n.Value
		}
	}
	for i := range findings {
		f := &findings[i]
		path, ok := f.Resource.Get(controlcheck.AttrPath)
		if !ok {
			path = defaultPath[f.RuleID]
		}
		f.Resource.Set("file", file)
		f.Resource.Set("line", strconv.Itoa(lineOf(&doc, path)))
		if _, ok := f.Resource.Get(controlcheck.AttrControlID); !ok && id != "" {
			f.Resource.Set(controlcheck.AttrControlID, id)
		}
	}
	return findings
}

// defaultPath locates findings that carry no path of their own.
var defaultPath = map[diag.RuleID]string{
	diag.RuleControlEmptyPredicate:   "unsafe_predicate",
	diag.RuleControlUndefinedParam:   "params",
	diag.RuleControlBadDurationParam: "params",
	diag.RuleControlMissingName:      "name",
	diag.RuleControlMissingDesc:      "description",
	diag.RuleControlBadSeverity:      "severity",
	diag.RuleControlBadType:          "type",
	diag.RuleControlBadIDFormat:      "id",
	diag.RuleControlDuplicateID:      "id",
}

func docRoot(doc *yamlv3.Node) *yamlv3.Node {
	if doc.Kind == yamlv3.DocumentNode && len(doc.Content) > 0 {
		return doc.Content[0]
	}
	return nil
}

func child(m *yamlv3.Node, key string) *yamlv3.Node {
	if m == nil || m.Kind != yamlv3.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}

func keyOf(m *yamlv3.Node, key string) *yamlv3.Node {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i]
		}
	}
	return m
}

// lineOf follows a path such as "unsafe_predicate.all[1].any[0]" and
// returns the line of the deepest node it reaches (1 for an empty path).
func lineOf(doc *yamlv3.Node, path string) int {
	cur := docRoot(doc)
	if cur == nil {
		return 1
	}
	line := cur.Line
	for part := range strings.SplitSeq(path, ".") {
		if part == "" {
			break
		}
		key, rest, _ := strings.Cut(part, "[")
		next := child(cur, key)
		keyLine := 0
		if next != nil && rest == "" {
			keyLine = keyOf(cur, key).Line
		}
		for next != nil && rest != "" {
			idx, after, _ := strings.Cut(rest, "]")
			n, err := strconv.Atoi(idx)
			if err != nil || next.Kind != yamlv3.SequenceNode || n >= len(next.Content) {
				break
			}
			next = next.Content[n]
			rest = strings.TrimPrefix(after, "[")
		}
		if next == nil {
			break
		}
		cur, line = next, next.Line
		if keyLine > 0 {
			line = keyLine // a mapping key: point at the key, not its value
		}
	}
	return line
}
