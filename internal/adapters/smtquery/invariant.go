package smtquery

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/sufield/stave/internal/core/smtlib"
)

// invariantEnv collects the constants an invariant predicate refers to:
// each property path is a PropString or Bool constant, and each literal
// string is its own PropString constant.
type invariantEnv struct {
	strings map[string]string // property path or literal key -> symbol
	bools   map[string]string // property path -> symbol
	used    map[string]bool   // constant names already declared
	bad     []string
}

func newInvariantEnv() *invariantEnv {
	return &invariantEnv{strings: map[string]string{}, bools: map[string]string{}, used: map[string]bool{}}
}

// symbol declares name, adding "#bool"/"#str" suffixes until it is unused:
// a path read both as a string and as a Bool needs two constants.
func (e *invariantEnv) symbol(name, suffix string) string {
	for e.used[name] {
		name += suffix
	}
	e.used[name] = true
	if !smtlib.SymbolRepresentable(name) {
		e.bad = append(e.bad, name)
		return "false"
	}
	return smtlib.Symbol(name)
}

func (e *invariantEnv) str(path string) string {
	key := "prop:" + path
	if s, ok := e.strings[key]; ok {
		return s
	}
	s := e.symbol(key, "#str")
	e.strings[key] = s
	return s
}

func (e *invariantEnv) literal(v string) string {
	key := "str:" + v
	if s, ok := e.strings[key]; ok {
		return s
	}
	s := e.symbol(key, "#str")
	e.strings[key] = s
	return s
}

// boolean returns the Bool constant for path.
func (e *invariantEnv) boolean(path string) string {
	if s, ok := e.bools[path]; ok {
		return s
	}
	s := e.symbol("prop:"+path, "#bool")
	e.bools[path] = s
	return s
}

// literals returns the string-literal constants, keyed by literal: two
// different literals are different values, so a property cannot equal both.
func (e *invariantEnv) literals() map[string]string {
	out := map[string]string{}
	for k, s := range e.strings {
		if strings.HasPrefix(k, "str:") {
			out[k] = s
		}
	}
	return out
}

// declarations returns the declare-const lines, sorted for stable output.
func (e *invariantEnv) declarations() []string {
	var out []string
	for _, s := range sortedKeys(e.strings) {
		out = append(out, fmt.Sprintf("(declare-const %s PropString)", e.strings[s]))
	}
	for _, s := range sortedKeys(e.bools) {
		out = append(out, fmt.Sprintf("(declare-const %s Bool)", e.bools[s]))
	}
	slices.Sort(out)
	return out
}

func buildPredicate(env *invariantEnv, p PredicateExport) string {
	if p.IsLeaf() {
		return buildLeaf(env, p)
	}
	children := make([]string, len(p.Children))
	for i := range p.Children {
		children[i] = buildPredicate(env, p.Children[i])
	}
	switch p.Combine {
	case "all":
		return and(children...)
	case "any":
		return or(children...)
	}
	return "true"
}

func buildLeaf(env *invariantEnv, p PredicateExport) string {
	if p.Property == "" {
		return "true"
	}
	switch p.Operator {
	case "eq":
		return leafEq(env, p)
	case "ne":
		return not(leafEq(env, p))
	case "present":
		return not(eq(env.str(p.Property), env.literal("__absent__")))
	case "absent":
		return eq(env.str(p.Property), env.literal("__absent__"))
	case "contains", "in":
		values, ok := p.Expected.([]any)
		if !ok || len(values) == 0 {
			return "true"
		}
		terms := make([]string, 0, len(values))
		for _, v := range values {
			terms = append(terms, eq(env.str(p.Property), env.literal(scalarString(v))))
		}
		return or(terms...)
	}
	return "true"
}

func leafEq(env *invariantEnv, p PredicateExport) string {
	switch v := p.Expected.(type) {
	case bool:
		return eq(env.boolean(p.Property), strconv.FormatBool(v))
	case string:
		return eq(env.str(p.Property), env.literal(v))
	default:
		return eq(env.str(p.Property), env.literal(scalarString(v)))
	}
}

func scalarString(v any) string {
	switch x := v.(type) {
	case nil:
		return "__nil__"
	case bool:
		if x {
			return "true"
		}
		return "false"
	case string:
		return x
	default:
		return fmt.Sprintf("%v", v)
	}
}
