package main

import (
	"fmt"
	"strings"
)

// smtQuestion is one satisfiability question about one principal.
type smtQuestion struct {
	principal, control string
	formula            string
}

// smtEncoder writes the questions of one pass. In the possible pass each
// undecided statement gets a free Boolean, so a solver may choose whether its
// condition holds. In the certain pass an undecided Allow never counts and an
// undecided Deny always does.
type smtEncoder struct {
	snap    *Snapshot
	certain bool
	free    map[string]string // statement -> Boolean
	header  strings.Builder
}

func newSMT(snap *Snapshot, certain bool) *smtEncoder {
	e := &smtEncoder{snap: snap, certain: certain, free: map[string]string{}}
	e.header.WriteString("(set-logic ALL)\n(declare-const t String)\n")
	return e
}

func (e *smtEncoder) questions() []smtQuestion {
	var out []smtQuestion
	for _, p := range e.snap.Principals {
		ways, controls := map[string][]string{}, []string{}
		for _, q := range questions {
			if ways[q.Control] == nil {
				controls = append(controls, q.Control)
			}
			ways[q.Control] = append(ways[q.Control], e.way(p, q))
		}
		for _, c := range controls {
			out = append(out, smtQuestion{p.ARN, c, or(ways[c])})
		}
	}
	return out
}

// way: t is one of the targets, and every action is allowed.
func (e *smtEncoder) way(p Principal, q Question) string {
	if q.Target == "assume_role" {
		return e.assume(p)
	}
	var targets []string
	for _, t := range e.snap.targets(p, q, e.certain) {
		targets = append(targets, "(= t "+smtString(t)+")")
	}
	out := []string{or(targets)}
	for _, a := range q.Actions {
		resource := "t"
		if !onTarget(a) {
			resource = smtString(e.snap.probe(a))
		}
		out = append(out, e.allowed(p, a, resource))
	}
	return and(out)
}

// assume: t is a role that p can assume. A role that names p in its trust
// policy needs no Allow from p's own policies, only no Deny; and if p is a role
// with a boundary, the boundary must allow it.
func (e *smtEncoder) assume(p Principal) string {
	named := []string{negateIf(true, or(e.matches(p.ARN+" id ", p.Identity, false, assumeRole, "t")))}
	if p.Kind == "role" && p.Bounded {
		named = append(named, e.layer(p.ARN+" bnd ", p.Boundary, assumeRole, "t"))
	}
	conditions := map[string]string{"named": and(named), "root": e.allowed(p, assumeRole, "t")}
	var roles []string
	for _, r := range e.snap.Principals {
		if r.ARN == p.ARN {
			continue
		}
		for _, how := range r.trustedAs(p, e.snap.Account, e.certain) {
			roles = append(roles, and([]string{"(= t " + smtString(r.ARN) + ")", conditions[how]}))
		}
	}
	return or(roles)
}

// allowed: the identity policies allow it and, if there is a boundary, so does
// the boundary. resource is an SMT term.
func (e *smtEncoder) allowed(p Principal, action, resource string) string {
	layers := []string{e.layer(p.ARN+" id ", p.Identity, action, resource)}
	if p.Bounded {
		layers = append(layers, e.layer(p.ARN+" bnd ", p.Boundary, action, resource))
	}
	return and(layers)
}

// layer: an Allow matches and no Deny does.
func (e *smtEncoder) layer(owner string, statements []Statement, action, resource string) string {
	allows := or(e.matches(owner, statements, true, action, resource))
	denies := e.matches(owner, statements, false, action, resource)
	if len(denies) == 0 {
		return allows
	}
	return and([]string{allows, negateIf(true, or(denies))})
}

// matches has a term for each Allow, or each Deny, that this pass counts.
func (e *smtEncoder) matches(owner string, statements []Statement, allow bool, action, resource string) []string {
	var out []string
	for _, s := range statements {
		undecided := len(s.Undecided) > 0
		if s.Allow != allow || undecided && e.certain && s.Allow {
			continue
		}
		match := []string{
			negateIf(s.NotAction, inAny(smtString(action), s.Actions)),
			negateIf(s.NotResource, inAny(resource, s.Resources)),
		}
		if undecided && !e.certain {
			match = append(match, e.freeBoolean(owner+s.ID))
		}
		out = append(out, and(match))
	}
	return out
}

func (e *smtEncoder) freeBoolean(statement string) string {
	name, ok := e.free[statement]
	if !ok {
		name = fmt.Sprintf("c%d", len(e.free))
		e.free[statement] = name
		fmt.Fprintf(&e.header, "(declare-const %s Bool)\n", name)
	}
	return name
}

func inAny(term string, patterns []string) string {
	var out []string
	for _, p := range patterns {
		out = append(out, "(str.in_re "+term+" "+smtRegex(p)+")")
	}
	return or(out)
}

// smtRegex: * is any text, ? is one character, the rest is literal.
func smtRegex(pattern string) string {
	var parts []string
	literal := func(s string) {
		if s != "" {
			parts = append(parts, "(str.to_re "+smtString(s)+")")
		}
	}
	start := 0
	for i, c := range pattern {
		if c != '*' && c != '?' {
			continue
		}
		literal(pattern[start:i])
		start = i + 1
		if c == '*' {
			parts = append(parts, "re.all")
		} else {
			parts = append(parts, "re.allchar")
		}
	}
	literal(pattern[start:])
	switch len(parts) {
	case 0:
		return `(str.to_re "")`
	case 1:
		return parts[0]
	}
	return "(re.++ " + strings.Join(parts, " ") + ")"
}

// smtString quotes text. SMT-LIB reads \u{...} in a string as an escape, so a
// backslash is written as one too.
func smtString(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, c := range s {
		switch {
		case c == '"':
			b.WriteString(`""`)
		case c == '\\' || c < ' ' || c > '~':
			fmt.Fprintf(&b, `\u{%x}`, c)
		default:
			b.WriteRune(c)
		}
	}
	b.WriteByte('"')
	return b.String()
}

func and(terms []string) string { return join("and", "true", terms) }
func or(terms []string) string  { return join("or", "false", terms) }

func join(op, empty string, terms []string) string {
	switch len(terms) {
	case 0:
		return empty
	case 1:
		return terms[0]
	}
	return "(" + op + " " + strings.Join(terms, " ") + ")"
}

func negateIf(yes bool, term string) string {
	if yes {
		return "(not " + term + ")"
	}
	return term
}

// checkScript asks every question and nothing else.
func (e *smtEncoder) checkScript(qs []smtQuestion) string {
	var b strings.Builder
	b.WriteString(e.header.String())
	for _, q := range qs {
		fmt.Fprintf(&b, "(push 1)\n(assert %s)\n(check-sat)\n(pop 1)\n", q.formula)
	}
	return b.String()
}

// witnessScript asks for a target, and whether witnesses[i] is one too. Every
// question must be satisfiable: get-value is an error after unsat.
func (e *smtEncoder) witnessScript(qs []smtQuestion, witnesses []string) string {
	var b strings.Builder
	b.WriteString(e.header.String())
	for i, q := range qs {
		fmt.Fprintf(&b, "(push 1)\n(assert %s)\n(check-sat)\n(get-value (t))\n(assert (= t %s))\n(check-sat)\n(pop 1)\n",
			q.formula, smtString(witnesses[i]))
	}
	return b.String()
}
