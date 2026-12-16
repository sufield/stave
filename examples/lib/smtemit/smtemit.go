// Package smtemit writes SMT-LIB 2 text for the example provers.
//
// The provers build their formulas here and print them; they never
// start a solver. Pipe the output into one:
//
//	go run ./examples/<example>/smtprove | z3 -in
//
// Every (check-sat) is preceded by an (echo) label that says what
// sat and unsat mean, so the solver's raw output explains itself.
package smtemit

import (
	"fmt"
	"io"
	"strconv"
	"strings"
)

// Doc writes one SMT-LIB document.
type Doc struct {
	w   io.Writer
	err error
}

// New returns a Doc that writes to w.
func New(w io.Writer) *Doc { return &Doc{w: w} }

// Err returns the first write error, if any.
func (d *Doc) Err() error { return d.err }

func (d *Doc) line(s string) {
	if d.err != nil {
		return
	}
	_, d.err = io.WriteString(d.w, s+"\n")
}

// Echo makes the solver print text verbatim.
func (d *Doc) Echo(format string, args ...any) {
	d.line(`(echo "` + strings.ReplaceAll(fmt.Sprintf(format, args...), `"`, `""`) + `")`)
}

// Check writes one self-contained query: the declarations, the
// assertions, a label naming what sat and unsat mean, and
// (check-sat), all inside (push 1) ... (pop 1).
func (d *Doc) Check(label, sat, unsat string, decls []string, asserts ...string) {
	d.line("(push 1)")
	for _, s := range decls {
		d.line(s)
	}
	for _, a := range asserts {
		d.line("(assert " + a + ")")
	}
	d.Echo("%s: sat = %s, unsat = %s", label, sat, unsat)
	d.line("(check-sat)")
	d.line("(pop 1)")
}

// Witnesses writes one query per candidate value of key (its index
// in labels): is the formula satisfiable with key fixed to that
// candidate? It replaces
// reading a witness out of a model, so the output has no model
// errors after an unsat answer.
func (d *Doc) Witnesses(key string, decls []string, formula string, labels []string, sat, unsat string) {
	for i, l := range labels {
		d.Check("  witness "+l, sat, unsat, decls,
			formula, Eq(key, Int(int64(i))))
	}
}

// IntDecl declares an Int constant.
func IntDecl(name string) string { return "(declare-const " + name + " Int)" }

// BoolDecl declares a Bool constant.
func BoolDecl(name string) string { return "(declare-const " + name + " Bool)" }

// Int is an integer literal.
func Int(v int64) string {
	if v < 0 {
		return "(- " + strconv.FormatInt(-v, 10) + ")"
	}
	return strconv.FormatInt(v, 10)
}

// Bool is a boolean literal.
func Bool(b bool) string { return strconv.FormatBool(b) }

// Eq is (= a b).
func Eq(a, b string) string { return "(= " + a + " " + b + ")" }

// Not is (not a).
func Not(a string) string { return "(not " + a + ")" }

// Implies is (=> a b).
func Implies(a, b string) string { return "(=> " + a + " " + b + ")" }

// And is the conjunction; true when empty.
func And(xs ...string) string { return nary("and", "true", xs) }

// Or is the disjunction; false when empty.
func Or(xs ...string) string { return nary("or", "false", xs) }

func nary(op, empty string, xs []string) string {
	switch len(xs) {
	case 0:
		return empty
	case 1:
		return xs[0]
	}
	return "(" + op + " " + strings.Join(xs, " ") + ")"
}

// OneOf says key equals one of vals; false when vals is empty.
func OneOf(key string, vals []int) string {
	xs := make([]string, 0, len(vals))
	for _, v := range vals {
		xs = append(xs, Eq(key, Int(int64(v))))
	}
	return Or(xs...)
}
