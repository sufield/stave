// Package controlcheck holds the control checks that need no observations.
// stave lint runs them on a user's controls and the catalog gate
// (architecture/catalog_gate_test.go) runs them on the built-in catalog.
// Every lookup that reads files or runs the engine is injected, so this
// package stays in core.
package controlcheck

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	policy "github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/internal/core/diag"
	"github.com/sufield/stave/internal/core/kernel"
	"github.com/sufield/stave/internal/core/predicate"
	"golang.org/x/mod/semver"
)

// Mode selects where the checks run: stave lint on a user's controls, the
// gate on the built-in catalog, or the loader before a user's controls are
// evaluated. Some rules run in only one of them.
type Mode int

const (
	Lint Mode = iota
	Gate
	// Eval runs only the rules marked eval in the registry.
	Eval
)

// Verdicts a test case can declare.
const (
	Violation    = "VIOLATION"
	Pass         = "PASS"
	Inconclusive = "INCONCLUSIVE"
)

// Lookups are the facts the checks read from outside core. A nil lookup
// switches off the rules that need it.
type Lookups struct {
	// ContractType is the collector contract's type for field (a path
	// without the "properties." prefix), or "" when the contract does
	// not list it or gives it no type.
	ContractType func(field string) string
	// AssetField looks field up in the asset type's observation schema.
	AssetField func(assetType, field string) (typ string, declared, known bool)
	// AssetType tells whether an asset type is in Stave's list of types. If
	// it isn't, hint names a type that is close to it, or is "".
	AssetType func(assetType string) (known bool, hint string)
	// FieldPaths lists the paths an asset type's schema declares.
	FieldPaths func(assetType string) []string
	// AssetKinds returns the kind fields that Stave's list of types has for
	// an asset type, with the allowed values of each. It is empty for a
	// type that isn't in the list.
	AssetKinds func(assetType string) map[string][]string
	// Builtin returns the built-in control with this ID.
	Builtin func(id kernel.ControlID) (*policy.ControlDefinition, bool)
	// Verdict evaluates one test case the way stave apply does.
	Verdict func(ctl *policy.ControlDefinition, tc policy.ControlTest) (string, error)
}

// Attribute keys every finding carries. subject and detail form the
// gate's baseline row; path locates the finding in the control's YAML.
const (
	AttrControlID = "control_id"
	AttrPath      = "path"
	AttrSubject   = "subject"
	AttrDetail    = "detail"
)

type checker struct {
	ctl  *policy.ControlDefinition
	mode Mode
	lk   Lookups
	out  []diag.Finding
}

// Check runs every rule for mode on one control.
func Check(ctl *policy.ControlDefinition, mode Mode, lk Lookups) []diag.Finding {
	c := &checker{ctl: ctl, mode: mode, lk: lk}
	for _, rule := range []func(){
		c.testNotApplicable,
		c.testVerdict,
		c.typeMismatch,
		c.orderOnString,
		c.undeclaredField,
		c.unknownAssetType,
		c.kindNotListed,
		c.contradiction,
		c.tautology,
		c.valueAndParam,
		c.shadowsBuiltin,
	} {
		rule()
	}
	return c.out
}

// Row is the finding's line in the gate baseline: RULE<TAB>subject<TAB>detail.
func Row(f diag.Finding) string {
	subject, _ := f.Resource.Get(AttrSubject)
	detail, _ := f.Resource.Get(AttrDetail)
	return string(f.RuleID) + "\t" + subject + "\t" + detail
}

// rules registers what a rule needs beyond its check. since is the control
// spec version the rule takes effect in: lint and evaluation report it as a
// warning for a control that declares an older version, and the gate
// ignores it. A rule not listed is v1.0.0 or a warning at every version.
// eval marks the rules that read only the predicate and can change a
// verdict: the loader runs them on user controls before evaluation.
var rules = map[diag.RuleID]struct {
	since string
	eval  bool
}{
	diag.RuleControlTestNotApplicable: {since: "v1.1.0"},
	diag.RuleControlTestVerdict:       {since: "v1.1.0"},
	diag.RuleControlTypeMismatch:      {since: "v1.1.0", eval: true},
	diag.RuleControlContradiction:     {since: "v1.1.0", eval: true},
	diag.RuleControlTautology:         {since: "v1.1.0", eval: true},
	diag.RuleControlValueAndParam:     {since: "v1.1.0", eval: true},
}

func (c *checker) add(rule diag.RuleID, warn bool, path, detail, msg, fix string) {
	spec := rules[rule]
	if c.mode == Eval && !spec.eval {
		return
	}
	if spec.since != "" && c.mode != Gate {
		v, _ := kernel.ParseControlVersion(c.ctl.DSLVersion)
		warn = warn || semver.Compare(v, spec.since) < 0
	}
	b := diag.NewFinding(rule).Message(msg).Remediation(fix).
		Attribute(AttrControlID, c.ctl.ID.String()).
		Attribute(AttrSubject, c.ctl.ID.String()).
		Attribute(AttrDetail, detail).
		Attribute(AttrPath, path)
	if warn {
		b = b.Warning()
	} else {
		b = b.Error()
	}
	c.out = append(c.out, b.Build())
}

// leaf is a predicate rule that compares a field, with its YAML path.
type leaf struct {
	rule policy.PredicateRule
	path string
}

// group is one any/all list with its YAML path.
type group struct {
	all   bool
	rules []policy.PredicateRule
	path  string
}

func (c *checker) walk(visitLeaf func(leaf), visitGroup func(group)) {
	var rec func(rules []policy.PredicateRule, all bool, path string)
	rec = func(rules []policy.PredicateRule, all bool, path string) {
		if visitGroup != nil {
			visitGroup(group{all: all, rules: rules, path: path})
		}
		for i := range rules {
			r := &rules[i]
			p := fmt.Sprintf("%s[%d]", path, i)
			if len(r.Any) > 0 {
				rec(r.Any, false, p+".any")
			}
			if len(r.All) > 0 {
				rec(r.All, true, p+".all")
			}
			if !r.Field.IsZero() && visitLeaf != nil {
				visitLeaf(leaf{rule: *r, path: p})
			}
		}
	}
	if len(c.ctl.UnsafePredicate.Any) > 0 {
		rec(c.ctl.UnsafePredicate.Any, false, "unsafe_predicate.any")
	}
	if len(c.ctl.UnsafePredicate.All) > 0 {
		rec(c.ctl.UnsafePredicate.All, true, "unsafe_predicate.all")
	}
}

func (c *checker) testNotApplicable() {
	for i, tc := range c.ctl.Tests {
		if c.applies(tc) {
			continue
		}
		c.add(diag.RuleControlTestNotApplicable, false, fmt.Sprintf("tests[%d]", i), testDetail(i, tc),
			fmt.Sprintf("test %q uses asset_type %q, which is not in applicable_asset_types, so the control is never evaluated on it", tc.Name, tc.Asset.AssetType),
			"Set the test's asset_type to one of the control's applicable_asset_types, or add the type to that list")
	}
}

func (c *checker) applies(tc policy.ControlTest) bool {
	return !c.ctl.HasApplicableAssetTypes() || c.ctl.AppliesToAssetType(kernel.AssetType(tc.Asset.AssetType))
}

func testDetail(i int, tc policy.ControlTest) string {
	return fmt.Sprintf("tests[%d] %s", i, tc.Name)
}

func (c *checker) testVerdict() {
	if c.lk.Verdict == nil {
		return
	}
	for i, tc := range c.ctl.Tests {
		if !c.applies(tc) {
			continue // reported as CONTROL_TEST_NOT_APPLICABLE
		}
		got, err := c.lk.Verdict(c.ctl, tc)
		if err != nil {
			got = "rejected fixture: " + err.Error()
		}
		if got == tc.Verdict {
			continue
		}
		c.add(diag.RuleControlTestVerdict, false, fmt.Sprintf("tests[%d]", i), testDetail(i, tc),
			fmt.Sprintf("test %q declares %s; stave apply returns %s", tc.Name, tc.Verdict, got),
			"Decide whether the test or the predicate is wrong, and correct that one")
	}
}

// literalKinds returns the kind of each literal a comparison uses:
// boolean, boolstr (a "true"/"false" string, which the observation
// loader turns into a boolean), string or number.
func literalKinds(v any) []string {
	switch x := v.(type) {
	case bool:
		return []string{"boolean"}
	case string:
		if strings.EqualFold(x, "true") || strings.EqualFold(x, "false") {
			return []string{"boolstr"}
		}
		return []string{"string"}
	case int, int64, uint64, float64:
		return []string{"number"}
	case []any:
		var out []string
		for _, e := range x {
			out = append(out, literalKinds(e)...)
		}
		return out
	}
	return nil
}

// compatible reports whether a literal of kind lk can equal a value of the
// declared type typ. Types other than scalars are not judged.
func compatible(typ, lk string) bool {
	switch typ {
	case "boolean":
		return lk == "boolean" || lk == "boolstr"
	case "string":
		return lk == "string" || lk == "boolstr"
	case "integer", "number":
		return lk == "number"
	}
	return true
}

// comparedLiteral returns the literal a comparison leaf tests the field
// against, or nil when it has none to check.
func comparedLiteral(r policy.PredicateRule) any {
	if r.ValueFromParam != "" {
		return nil
	}
	switch r.Op {
	case predicate.OpEq, predicate.OpNe, predicate.OpIn, predicate.OpContains,
		predicate.OpLt, predicate.OpLte, predicate.OpGt, predicate.OpGte:
		return r.Value.Raw()
	}
	return nil
}

func propertyField(r policy.PredicateRule) (string, bool) {
	f := r.Field.String()
	return strings.TrimPrefix(f, "properties."), strings.HasPrefix(f, "properties.")
}

// typeMismatch fires only where the contract and every applicable asset
// schema agree on the field's type: when they disagree, neither is
// evidence, and the author must not be told a correct control is wrong.
func (c *checker) typeMismatch() {
	if c.lk.ContractType == nil || c.lk.AssetField == nil || !c.ctl.HasApplicableAssetTypes() {
		return
	}
	c.walk(func(l leaf) {
		field, ok := propertyField(l.rule)
		lit := comparedLiteral(l.rule)
		if !ok || lit == nil {
			return
		}
		typ := c.lk.ContractType(field)
		if typ == "" {
			return
		}
		for _, at := range c.ctl.ApplicableAssetTypes {
			if st, _, _ := c.lk.AssetField(string(at), field); st != typ {
				return
			}
		}
		for _, lk := range literalKinds(lit) {
			if !compatible(typ, lk) {
				c.add(diag.RuleControlTypeMismatch, false, l.path, field,
					fmt.Sprintf("%s is declared %s by the collector contract and the asset schema; the control compares it with %s", field, typ, literalKey(lit)),
					fmt.Sprintf("Compare %s with a %s literal", field, typ))
				return
			}
		}
	}, nil)
}

func (c *checker) orderOnString() {
	c.walk(func(l leaf) {
		switch l.rule.Op {
		case predicate.OpLt, predicate.OpLte, predicate.OpGt, predicate.OpGte:
		default:
			return
		}
		s, ok := l.rule.Value.Raw().(string)
		if !ok || l.rule.ValueFromParam != "" {
			return
		}
		c.add(diag.RuleControlOrderOnString, c.mode == Lint, l.path, l.rule.Field.String()+" "+string(l.rule.Op),
			fmt.Sprintf("%s %s %q orders strings, which compares them character by character: \"TLSv1.0\" sorts after \"1.2\"", l.rule.Field, l.rule.Op, s),
			"Compare with eq/ne/in against the exact unsafe values, or have the collector emit a number")
	}, nil)
}

// undeclaredField and unknownAssetType are warnings in lint (users may
// bring their own collectors) and do not run in the gate, where
// internal/schemas/control_fields_test.go already holds the catalog to them.
func (c *checker) undeclaredField() {
	if c.mode != Lint || c.lk.AssetField == nil {
		return
	}
	seen := map[string]bool{}
	c.walk(func(l leaf) {
		field, ok := propertyField(l.rule)
		if !ok {
			return
		}
		for _, at := range c.ctl.ApplicableAssetTypes {
			_, declared, known := c.lk.AssetField(string(at), field)
			if !known || declared || seen[string(at)+field] {
				continue
			}
			seen[string(at)+field] = true
			fix := "Declare the field in the asset type's schema, or correct the path"
			if near := closest(field, c.fieldPaths(string(at))); near != "" {
				fix = fmt.Sprintf("Did you mean properties.%s?", near)
			}
			c.add(diag.RuleControlUndeclaredField, true, l.path, string(at)+" "+field,
				fmt.Sprintf("properties.%s is not declared in the %s schema", field, at), fix)
		}
	}, nil)
}

func (c *checker) fieldPaths(assetType string) []string {
	if c.lk.FieldPaths == nil {
		return nil
	}
	return c.lk.FieldPaths(assetType)
}

func (c *checker) unknownAssetType() {
	if c.mode != Lint || c.lk.AssetType == nil {
		return
	}
	for i, at := range c.ctl.ApplicableAssetTypes {
		known, hint := c.lk.AssetType(string(at))
		if known {
			continue
		}
		if hint != "" {
			hint += " "
		}
		c.add(diag.RuleControlUnknownAssetType, true, fmt.Sprintf("applicable_asset_types[%d]", i), string(at),
			fmt.Sprintf("Stave doesn't know the asset type %s, so it can't check its fields", at),
			hint+"Correct the name, or keep it if your snapshots have assets of this type")
	}
}

// kindNotListed finds a control that asks for a kind that the list of types
// doesn't allow: it never fires on the resource it is about. A kind may belong
// to only one of the control's types, so it needs one type that allows it, and
// each type needs one kind that can match. A type that isn't in the list may be
// the user's own, and is skipped.
func (c *checker) kindNotListed() {
	if c.lk.AssetKinds == nil {
		return
	}
	asked := map[string][]string{} // kind field -> values
	var leaves []leaf
	c.walk(func(l leaf) {
		field, ok := propertyField(l.rule)
		values := literalStrings(comparedLiteral(l.rule))
		if !ok || !strings.HasSuffix(field, ".kind") || len(values) == 0 || (l.rule.Op != predicate.OpEq && l.rule.Op != predicate.OpIn) {
			return
		}
		asked[field] = append(asked[field], values...)
		leaves = append(leaves, l)
	}, nil)
	if len(leaves) == 0 {
		return
	}

	allowed := map[string][]string{} // kind field -> what the control's types allow
	for i, at := range c.ctl.ApplicableAssetTypes {
		kinds := c.lk.AssetKinds(string(at))
		if kinds == nil {
			return
		}
		matches, listed := false, false
		for field, values := range asked {
			allowed[field] = append(allowed[field], kinds[field]...)
			listed = listed || len(kinds[field]) > 0
			matches = matches || slices.ContainsFunc(values, func(v string) bool { return slices.Contains(kinds[field], v) })
		}
		if !matches && len(c.ctl.ApplicableAssetTypes) > 1 && (listed || c.mode == Gate) {
			c.add(diag.RuleControlKindTypeMismatch, false, fmt.Sprintf("applicable_asset_types[%d]", i), string(at),
				fmt.Sprintf("%s asks for no kind that %s has, so it never fires on it", c.ctl.ID, at),
				fmt.Sprintf("Ask for the kind of %s too, or remove it from applicable_asset_types", at))
		}
	}
	if !c.ctl.HasApplicableAssetTypes() {
		return
	}
	for i := range leaves {
		l := &leaves[i]
		field, _ := propertyField(l.rule)
		ok := allowed[field]
		if len(ok) == 0 && c.mode != Gate {
			continue
		}
		for _, v := range literalStrings(comparedLiteral(l.rule)) {
			if slices.Contains(ok, v) {
				continue
			}
			fix := "Correct the kind or the asset type"
			if len(ok) > 0 {
				fix = fmt.Sprintf("Use %s, or correct the asset type", strings.Join(slices.Compact(slices.Sorted(slices.Values(ok))), " or "))
			}
			c.add(diag.RuleControlKindTypeMismatch, false, l.path, field+" "+v,
				fmt.Sprintf("%s asks for %s %s, which %v never has, so it can't fire", c.ctl.ID, field, v, c.ctl.ApplicableAssetTypes), fix)
		}
	}
}

// literalStrings returns the strings of a literal: one, or those in a list.
func literalStrings(v any) []string {
	switch v := v.(type) {
	case string:
		return []string{v}
	case []string:
		return v
	case []any:
		var out []string
		for _, e := range v {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func (c *checker) contradiction() {
	c.walk(nil, func(g group) {
		if !g.all {
			return
		}
		want := map[string]string{}
		for i := range g.rules {
			r := &g.rules[i]
			lit := comparedLiteral(*r)
			if r.Op != predicate.OpEq || lit == nil {
				continue
			}
			v := literalKey(lit)
			f := r.Field.String()
			if prev, ok := want[f]; ok && prev != v {
				c.add(diag.RuleControlContradiction, false, fmt.Sprintf("%s[%d]", g.path, i), f,
					fmt.Sprintf("one all group requires %s to equal both %s and %s, so the control can never fire", f, prev, v),
					"Remove one of the two eq rules, or move them into an any group")
				return
			}
			want[f] = v
		}
	})
}

func (c *checker) tautology() {
	c.walk(nil, func(g group) {
		if g.all {
			return
		}
		eq := map[string]bool{}
		ne := map[string]bool{}
		for i := range g.rules {
			r := &g.rules[i]
			lit := comparedLiteral(*r)
			if lit == nil {
				continue
			}
			k := r.Field.String() + "\x00" + literalKey(lit)
			switch r.Op {
			case predicate.OpEq:
				eq[k] = true
			case predicate.OpNe:
				ne[k] = true
			}
		}
		for i := range g.rules {
			r := &g.rules[i]
			lit := comparedLiteral(*r)
			if lit == nil || r.Op != predicate.OpEq {
				continue
			}
			if k := r.Field.String() + "\x00" + literalKey(lit); ne[k] {
				c.add(diag.RuleControlTautology, false, fmt.Sprintf("%s[%d]", g.path, i), r.Field.String(),
					fmt.Sprintf("one any group contains both %s eq %s and %s ne %s, so the control fires on every present value", r.Field, literalKey(lit), r.Field, literalKey(lit)),
					"Remove one of the two rules")
				return
			}
		}
	})
}

func literalKey(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprint(v)
	}
	return string(b)
}

func (c *checker) valueAndParam() {
	c.walk(func(l leaf) {
		if l.rule.ValueFromParam == "" || l.rule.Value.Raw() == nil {
			return
		}
		c.add(diag.RuleControlValueAndParam, false, l.path, l.rule.Field.String(),
			fmt.Sprintf("%s sets both value and value_from_param %q; only one is used", l.rule.Field, l.rule.ValueFromParam),
			"Keep value or value_from_param, not both")
	}, nil)
}

func (c *checker) shadowsBuiltin() {
	if c.mode != Lint || c.lk.Builtin == nil {
		return
	}
	b, ok := c.lk.Builtin(c.ctl.ID)
	if !ok || literalKey(b.UnsafePredicate) == literalKey(c.ctl.UnsafePredicate) {
		return
	}
	c.add(diag.RuleControlShadowsBuiltin, true, "id", c.ctl.ID.String(),
		fmt.Sprintf("%s is a built-in control ID, but this control's predicate differs from the built-in one", c.ctl.ID),
		"Give your control its own ID")
}

// ContractConflicts reports, once per field, where the collector
// contract's type contradicts how a built-in control compares the field.
// Both files are generated from the controls, so neither side is evidence:
// the message names both and leaves the decision to the source API.
func ContractConflicts(ctls []policy.ControlDefinition, contractType func(string) string) []diag.Finding {
	type use struct{ id, lit, kind string }
	uses := map[string][]use{}
	for i := range ctls {
		c := &checker{ctl: &ctls[i]}
		c.walk(func(l leaf) {
			field, ok := propertyField(l.rule)
			lit := comparedLiteral(l.rule)
			if !ok || lit == nil {
				return
			}
			typ := contractType(field)
			for _, lk := range literalKinds(lit) {
				if typ != "" && !compatible(typ, lk) {
					uses[field] = append(uses[field], use{ctls[i].ID.String(), literalKey(lit), lk})
					return
				}
			}
		}, nil)
	}
	fields := make([]string, 0, len(uses))
	for f := range uses {
		fields = append(fields, f)
	}
	slices.Sort(fields)
	out := make([]diag.Finding, 0, len(fields))
	for _, f := range fields {
		us := uses[f]
		slices.SortFunc(us, func(a, b use) int { return strings.Compare(a.id, b.id) })
		typ := contractType(f)
		out = append(out, diag.NewFinding(diag.RuleContractTypeConflict).Error().
			Message(fmt.Sprintf("contract declares %s for %s; %s compares with %s %s; decide the type from the source API", typ, f, us[0].id, us[0].kind, us[0].lit)).
			Remediation("Fix the type in the contract generator or the control, whichever the source API contradicts").
			Attribute(AttrSubject, f).
			Attribute(AttrDetail, "contract "+typ+"; literal "+us[0].kind).
			Build())
	}
	return out
}

// closest returns the declared path nearest to field by edit distance,
// or "" when none is close.
func closest(field string, paths []string) string {
	best, bestD := "", len(field)/3+1
	for _, p := range paths {
		if d := distance(field, p); d < bestD {
			best, bestD = p, d
		}
	}
	return best
}

func distance(a, b string) int {
	prev := make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(a); i++ {
		cur := make([]int, len(b)+1)
		cur[0] = i
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
		}
		prev = cur
	}
	return prev[len(b)]
}
