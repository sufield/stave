package main

import (
	"fmt"
	"io"
	"strings"

	policy "github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/internal/core/predicate"
	"github.com/sufield/stave/internal/core/smtlib"
)

// writeEquivalenceSMT writes, for one predicate, an SMT-LIB v2 block that
// asks whether the CEL translation and the reference semantics disagree on
// some input. Pipe the output into a solver (`| z3 -in`): the echo line
// before each (check-sat) says what sat and unsat mean.
//
// Each field is modeled as five Bools: has (present?), eq (equals the
// predicate value?), empty (nil/empty?), typemismatch (value type differs
// from the predicate value type?) and gt (greater than the predicate
// value?). typemismatch carries the key difference: CEL is typed
// (mismatch → error → false), while the reference evaluator compares
// Sprint output and ignores type.
func writeEquivalenceSMT(w io.Writer, id string, pred policy.UnsafePredicate, fields []fieldInfo) {
	if len(fields) == 0 {
		fmt.Fprintf(w, "(echo %s)\n", smtlib.Quote(id+": SKIP (no fields)"))
		return
	}
	fmt.Fprintln(w, "(push 1)")
	fmt.Fprintf(w, "(echo %s)\n", smtlib.Quote(id+": sat = DIVERGE (CEL and the reference evaluator disagree on some input), unsat = EQUIV (they agree on every input)"))
	seen := make(map[string]bool, len(fields))
	for _, f := range fields {
		if seen[f.Path] {
			continue
		}
		seen[f.Path] = true
		for _, v := range fieldVars(f.Path) {
			fmt.Fprintf(w, "(declare-const %s Bool)\n", v)
		}
	}
	ref := predicateFormula(pred, seen, false)
	cel := predicateFormula(pred, seen, true)
	fmt.Fprintf(w, "(assert (xor %s %s))\n", ref, cel)
	fmt.Fprintln(w, "(check-sat)")
	fmt.Fprintln(w, "(pop 1)")
}

type fieldSyms struct{ has, eq, empty, mismatch, gt string }

func symsFor(path string) fieldSyms {
	return fieldSyms{
		has:      smtlib.Symbol("has_" + path),
		eq:       smtlib.Symbol("eq_" + path),
		empty:    smtlib.Symbol("empty_" + path),
		mismatch: smtlib.Symbol("typemismatch_" + path),
		gt:       smtlib.Symbol("gt_" + path),
	}
}

func fieldVars(path string) []string {
	s := symsFor(path)
	return []string{s.has, s.eq, s.empty, s.mismatch, s.gt}
}

func and(xs ...string) string { return "(and " + strings.Join(xs, " ") + ")" }
func or(xs ...string) string  { return "(or " + strings.Join(xs, " ") + ")" }
func not(x string) string     { return "(not " + x + ")" }

// predicateFormula: all-rules conjoined, then conjoined with the any-rules
// disjunction (an empty side drops out; both empty is true).
func predicateFormula(pred policy.UnsafePredicate, known map[string]bool, celMode bool) string {
	var all, anyOf []string
	for _, r := range pred.All {
		all = append(all, ruleFormula(r, known, celMode))
	}
	for _, r := range pred.Any {
		anyOf = append(anyOf, ruleFormula(r, known, celMode))
	}
	parts := all
	if len(anyOf) > 0 {
		parts = append(parts, or(append(anyOf, "false")...))
	}
	if len(parts) == 0 {
		return "true"
	}
	return and(append(parts, "true")...)
}

func ruleFormula(r policy.PredicateRule, known map[string]bool, celMode bool) string {
	if len(r.All) > 0 || len(r.Any) > 0 {
		return predicateFormula(policy.UnsafePredicate{All: r.All, Any: r.Any}, known, celMode)
	}
	if r.Field.IsZero() {
		return "true"
	}
	path := r.Field.String()
	if !known[path] {
		return "false"
	}
	s := symsFor(path)
	if celMode {
		return ruleCEL(r.Op, s)
	}
	return ruleRef(r.Op, s)
}

// ruleRef encodes the reference evaluator: Sprint comparison, so type
// mismatches are invisible.
func ruleRef(op predicate.Operator, s fieldSyms) string {
	switch op {
	case predicate.OpEq:
		return and(s.has, s.eq)
	case predicate.OpNe:
		return or(not(s.has), not(s.eq))
	case predicate.OpGt:
		return and(s.has, s.gt)
	case predicate.OpGte:
		return and(s.has, or(s.gt, s.eq))
	case predicate.OpLt:
		return and(s.has, not(s.gt), not(s.eq))
	case predicate.OpLte:
		return and(s.has, or(not(s.gt), s.eq))
	case predicate.OpMissing:
		return or(not(s.has), s.empty)
	case predicate.OpPresent:
		return and(s.has, not(s.empty))
	default:
		return "true"
	}
}

// ruleCEL encodes the CEL evaluator: typed comparison, so a type mismatch
// is a runtime error, which evaluates to false.
func ruleCEL(op predicate.Operator, s fieldSyms) string {
	typed := not(s.mismatch)
	switch op {
	case predicate.OpEq:
		return and(s.has, typed, s.eq)
	case predicate.OpNe:
		return or(not(s.has), and(typed, not(s.eq)))
	case predicate.OpGt:
		return and(s.has, typed, s.gt)
	case predicate.OpGte:
		return and(s.has, typed, or(s.gt, s.eq))
	case predicate.OpLt:
		return and(s.has, typed, not(s.gt), not(s.eq))
	case predicate.OpLte:
		return and(s.has, typed, or(not(s.gt), s.eq))
	case predicate.OpMissing:
		return or(not(s.has), s.empty)
	case predicate.OpPresent:
		return and(s.has, not(s.empty))
	default:
		return "true"
	}
}
