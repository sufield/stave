// CEL agreement with an independent reference evaluator.
//
// The same generated predicate is (a) evaluated through Stave's real CEL path,
// the engine's truth source, and (b) evaluated by refEval below, a direct
// reading of the operator semantics over the same AST. A divergence is a CEL
// operator-semantics bug: the facts Stave exports to a reasoning engine would
// disagree with the verdicts it renders internally.
//
// This used to discharge the formula with the z3 binary. Stave never starts a
// reasoning engine (they are reached only by piping Stave's output), and these
// formulas are ground (b and n are fixed), so direct evaluation decides them
// exactly. The SMT-LIB rendering is kept for failure messages, so a mismatch
// can still be replayed by hand: echo the formula into z3 -in.
//
// Scoped to eq/ne on a Bool field and eq/ne/gt/lt/gte/lte on an Int field,
// composed with any/all (incl. one nested level).
package cel_test

import (
	"strconv"
	"strings"
	"testing"

	"pgregory.net/rapid"

	stavecel "github.com/sufield/stave/internal/adapters/cel"
	"github.com/sufield/stave/internal/core/asset"
	policy "github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/internal/core/predicate"
)

// --- intermediate predicate AST: the single source from which we derive BOTH
// the controldef.UnsafePredicate (for CEL) and the SMT-LIB string (for Z3), so
// the two sides provably encode the same predicate. ---

type leaf struct {
	isBool  bool
	op      predicate.Operator
	valBool bool
	valInt  int
}

type ruleNode struct {
	leaf   *leaf
	nested *node
}

type node struct {
	logic string // "any" (OR) or "all" (AND)
	rules []ruleNode
}

func genLeaf(rt *rapid.T) *leaf {
	if rapid.Bool().Draw(rt, "is_bool_field") {
		op := rapid.SampledFrom([]predicate.Operator{predicate.OpEq, predicate.OpNe}).Draw(rt, "bool_op")
		return &leaf{isBool: true, op: op, valBool: rapid.Bool().Draw(rt, "bool_val")}
	}
	op := rapid.SampledFrom([]predicate.Operator{
		predicate.OpEq, predicate.OpNe, predicate.OpGt, predicate.OpLt, predicate.OpGte, predicate.OpLte,
	}).Draw(rt, "int_op")
	return &leaf{isBool: false, op: op, valInt: rapid.IntRange(0, 4).Draw(rt, "int_val")}
}

func genNode(rt *rapid.T, depth int) node {
	logic := "all"
	if rapid.Bool().Draw(rt, "logic_any") {
		logic = "any"
	}
	n := rapid.IntRange(1, 3).Draw(rt, "rule_count")
	rules := make([]ruleNode, n)
	for i := range rules {
		if depth < 1 && rapid.IntRange(0, 3).Draw(rt, "nest") == 0 {
			sub := genNode(rt, depth+1)
			rules[i] = ruleNode{nested: &sub}
		} else {
			rules[i] = ruleNode{leaf: genLeaf(rt)}
		}
	}
	return node{logic: logic, rules: rules}
}

// --- AST -> controldef.UnsafePredicate ---

func fieldOf(l leaf) predicate.FieldPath {
	if l.isBool {
		return predicate.NewFieldPath("properties.b")
	}
	return predicate.NewFieldPath("properties.n")
}

func leafToRule(l leaf) policy.PredicateRule {
	r := policy.PredicateRule{Field: fieldOf(l), Op: l.op}
	if l.isBool {
		r.Value = policy.NewOperand(l.valBool)
	} else {
		r.Value = policy.NewOperand(l.valInt)
	}
	return r
}

func nodeRules(n node) []policy.PredicateRule {
	out := make([]policy.PredicateRule, len(n.rules))
	for i, r := range n.rules {
		switch {
		case r.leaf != nil:
			out[i] = leafToRule(*r.leaf)
		case r.nested.logic == "any":
			out[i] = policy.PredicateRule{Any: nodeRules(*r.nested)}
		default:
			out[i] = policy.PredicateRule{All: nodeRules(*r.nested)}
		}
	}
	return out
}

func nodeToPredicate(n node) policy.UnsafePredicate {
	if n.logic == "any" {
		return policy.UnsafePredicate{Any: nodeRules(n)}
	}
	return policy.UnsafePredicate{All: nodeRules(n)}
}

// --- AST -> SMT-LIB formula ---

func leafToSMT(l leaf) string {
	if l.isBool {
		v := strconv.FormatBool(l.valBool)
		if l.op == predicate.OpNe {
			return "(not (= b " + v + "))"
		}
		return "(= b " + v + ")"
	}
	v := strconv.Itoa(l.valInt)
	switch l.op {
	case predicate.OpNe:
		return "(not (= n " + v + "))"
	case predicate.OpGt:
		return "(> n " + v + ")"
	case predicate.OpLt:
		return "(< n " + v + ")"
	case predicate.OpGte:
		return "(>= n " + v + ")"
	case predicate.OpLte:
		return "(<= n " + v + ")"
	default: // OpEq
		return "(= n " + v + ")"
	}
}

func nodeToSMT(n node) string {
	parts := make([]string, len(n.rules))
	for i, r := range n.rules {
		if r.leaf != nil {
			parts[i] = leafToSMT(*r.leaf)
		} else {
			parts[i] = nodeToSMT(*r.nested)
		}
	}
	if len(parts) == 1 {
		return parts[0]
	}
	conn := "and"
	if n.logic == "any" {
		conn = "or"
	}
	return "(" + conn + " " + strings.Join(parts, " ") + ")"
}

// refEval evaluates the predicate AST at b=bv, n=nv.
func refEval(n node, bv bool, nv int) bool {
	anyOf := n.logic == "any"
	for _, r := range n.rules {
		var v bool
		if r.leaf != nil {
			v = refLeaf(*r.leaf, bv, nv)
		} else {
			v = refEval(*r.nested, bv, nv)
		}
		if anyOf && v {
			return true
		}
		if !anyOf && !v {
			return false
		}
	}
	return !anyOf
}

func refLeaf(l leaf, bv bool, nv int) bool {
	if l.isBool {
		if l.op == predicate.OpNe {
			return bv != l.valBool
		}
		return bv == l.valBool
	}
	switch l.op {
	case predicate.OpNe:
		return nv != l.valInt
	case predicate.OpGt:
		return nv > l.valInt
	case predicate.OpLt:
		return nv < l.valInt
	case predicate.OpGte:
		return nv >= l.valInt
	case predicate.OpLte:
		return nv <= l.valInt
	default: // OpEq
		return nv == l.valInt
	}
}

// TestProperty_CELMatchesReference asserts that for every generated predicate
// and asset, Stave's CEL verdict equals the reference evaluator's verdict.
func TestProperty_CELMatchesReference(t *testing.T) {
	eval, err := stavecel.NewPredicateEval()
	if err != nil {
		t.Fatalf("NewPredicateEval: %v", err)
	}

	rapid.Check(t, func(rt *rapid.T) {
		ast := genNode(rt, 0)
		pred := nodeToPredicate(ast)
		formula := nodeToSMT(ast)

		bv := rapid.Bool().Draw(rt, "asset_b")
		nv := rapid.IntRange(0, 4).Draw(rt, "asset_n")
		a := asset.Asset{
			ID:         "ref-prop",
			Type:       "test_resource",
			Properties: map[string]any{"b": bv, "n": nv},
		}

		verdictCEL, evalErr := eval(&policy.ControlDefinition{ID: "CTL.PROP.REF.001", UnsafePredicate: pred}, a, nil)
		if evalErr != nil {
			rt.Fatalf("CEL eval error on a well-formed predicate: %v\nformula: %s\nasset: b=%v n=%d", evalErr, formula, bv, nv)
		}

		verdictRef := refEval(ast, bv, nv)

		if verdictCEL != verdictRef {
			rt.Fatalf("CEL and the reference evaluator disagree on the same predicate:\n"+
				"  predicate (SMT): %s\n  asset: b=%v n=%d\n  CEL=%v  reference=%v",
				formula, bv, nv, verdictCEL, verdictRef)
		}
	})
}
