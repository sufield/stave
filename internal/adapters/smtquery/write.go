package smtquery

import (
	"bufio"
	"cmp"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/sufield/stave/internal/core/smtlib"
)

// Queries lists the query names Write accepts.
var Queries = []string{"compatibility", "reachability", "conflict", "choke-point", "invariant"}

// reachabilityMaxHops bounds role-assumption chains, as before.
const reachabilityMaxHops = 5

// Query names one query and its parameters.
type Query struct {
	Name        string
	Principal   string
	Action      string
	Resource    string
	InvariantID string
}

// UnmodeledError reports a query parameter that is not in the snapshot's
// universe. No SMT-LIB is written for it: there is nothing to ask a solver.
type UnmodeledError struct{ Reason string }

func (e *UnmodeledError) Error() string { return e.Reason }

// Write writes q as one self-contained SMT-LIB v2 document.
func Write(w io.Writer, m *Model, q Query) error {
	d := &doc{w: bufio.NewWriter(w)}
	q.Principal = principalKey(q.Principal)
	var err error
	switch q.Name {
	case "compatibility":
		err = m.writeCompatibility(d, q)
	case "reachability":
		err = m.writeReachability(d, q)
	case "conflict":
		m.writeConflict(d)
	case "choke-point":
		err = m.writeChokePoint(d, q)
	case "invariant":
		err = m.writeInvariant(d, q)
	default:
		return fmt.Errorf("smtquery: unknown query %q (valid: %s)", q.Name, strings.Join(Queries, ", "))
	}
	if err != nil {
		return err
	}
	return d.flush()
}

func (m *Model) writeCompatibility(d *doc, q Query) error {
	p, a, r, err := m.triple(q.Principal, q.Action, q.Resource)
	if err != nil {
		return err
	}
	d.header("compatibility",
		[]string{"resource_policy", "kms_key_policy", "trust_policy", identityModeled},
		[]string{"scp", "permissions_boundary", "session_policy", "vpc_endpoint_policy"})
	m.declarePolicyModel(d)
	d.check(fmt.Sprintf("compatibility: %s %s %s | sat = permitted, unsat = not permitted", q.Principal, q.Action, q.Resource),
		call("access", p, a, r, "false"))
	if m.accountUnknown(q.Resource) {
		d.check(cannotTell(q.Resource, q.Principal),
			call("access", p, a, r, "true"), not(call("access", p, a, r, "false")))
	}
	return nil
}

func (m *Model) writeReachability(d *doc, q Query) error {
	to, ok := m.resources[q.Resource]
	if !ok {
		return &UnmodeledError{Reason: fmt.Sprintf("resource %q not present in the snapshot's resource universe", q.Resource)}
	}
	d.header("reachability",
		[]string{"resource_policy", "kms_key_policy", "trust_policy", identityModeled, "assume_role_chain_every_hop"},
		[]string{"scp", "permissions_boundary", "session_policy", "vpc_endpoint_policy",
			fmt.Sprintf("assume_role_chain_depth>%d", reachabilityMaxHops)})
	m.declarePolicyModel(d)
	d.comment("One block per role chain from the principal (a -> b: a assumes b; => R: the last one acts on R).")
	d.comment("Every hop is checked against the policies; the resource is reachable if any block is sat.")
	chains := m.enumerateChains(q.Principal)
	for _, chain := range chains {
		d.check(fmt.Sprintf("reachability: %s => %s | sat = reachable through this chain", strings.Join(chain, " -> "), q.Resource),
			m.chainTerm(chain, to, nil, "false"))
	}
	if m.accountUnknown(q.Resource) {
		d.check(cannotTell(q.Resource, "the principal acting on it"),
			m.anyChain(chains, to, nil, "true"), not(m.anyChain(chains, to, nil, "false")))
	}
	return nil
}

func (m *Model) writeConflict(d *doc) {
	d.header("conflict",
		[]string{"resource_policy", "kms_key_policy", identityModeled},
		[]string{"scp", "permissions_boundary", "session_policy", "condition_value_context"})
	m.declarePolicyModel(d)
	allows, denies := m.split(nil)
	label := "conflict | sat = some request matches both an Allow and a Deny, unsat = no request does"
	if len(allows) == 0 || len(denies) == 0 {
		d.comment("No Allow/Deny pair in the model, so no conflict is possible.")
		d.check(label, "false")
		return
	}
	d.check(label, or(callAll(allows, evalPrincipal, evalAction, evalResource, "false")...),
		or(callAll(denies, evalPrincipal, evalAction, evalResource, "false")...))
}

// writeChokePoint asks, for each Allow statement, whether every path from
// the principal to the resource still exists without it. A statement
// whose block is unsat is a choke point: removing it alone breaks the path.
func (m *Model) writeChokePoint(d *doc, q Query) error {
	to, ok := m.resources[q.Resource]
	if !ok {
		return &UnmodeledError{Reason: fmt.Sprintf("resource %q not present in the snapshot's resource universe", q.Resource)}
	}
	d.header("choke-point",
		[]string{"resource_policy", "kms_key_policy", "trust_policy", identityModeled, "assume_role_chain_every_hop"},
		[]string{"scp", "permissions_boundary", "session_policy", "minimal_cover_optimality"})
	m.declarePolicyModel(d)
	chains := m.enumerateChains(q.Principal)
	reach := func(suppressed map[int]bool) string { return m.anyChain(chains, to, suppressed, "false") }
	d.check(fmt.Sprintf("choke-point: path %s => %s | sat = a path exists, unsat = no path, nothing to break", q.Principal, q.Resource),
		reach(nil))
	if m.accountUnknown(q.Resource) {
		d.check(cannotTell(q.Resource, "the principal acting on it"),
			m.anyChain(chains, to, nil, "true"), not(reach(nil)))
	}

	var candidates []int
	for i := range m.stmts {
		if m.stmts[i].effect == "Allow" {
			candidates = append(candidates, i)
		}
	}
	slices.SortFunc(candidates, func(a, b int) int {
		return cmp.Compare(m.stmts[a].assertionName, m.stmts[b].assertionName)
	})
	for _, idx := range candidates {
		d.check(fmt.Sprintf("choke-point: without %s | unsat = removing this statement breaks every path", m.stmts[idx].assertionName),
			reach(map[int]bool{idx: true}))
	}
	return nil
}

func (m *Model) writeInvariant(d *doc, q Query) error {
	def, ok := m.invariants[q.InvariantID]
	if !ok {
		return &UnmodeledError{Reason: fmt.Sprintf("invariant %q not present in the loaded catalog", q.InvariantID)}
	}
	env := newInvariantEnv()
	predicate := buildPredicate(env, def.Predicate)
	if len(env.bad) > 0 {
		return fmt.Errorf("smtquery: invariant %s: %d value(s) contain '|' or '\\' and cannot be written as SMT-LIB symbols, first: %q", q.InvariantID, len(env.bad), env.bad[0])
	}
	d.header("invariant",
		[]string{"predicate_tree", "eq_ne_in_present_absent_operators"},
		[]string{"condition_value_context", "open_universe_string_constraints"})
	d.line("(declare-sort PropString 0)")
	for _, decl := range env.declarations() {
		d.line(decl)
	}
	d.distinct(env.literals())
	d.check(fmt.Sprintf("invariant: %s | sat = an input triggers the unsafe condition (invariant does not hold), unsat = invariant holds", q.InvariantID),
		predicate)
	return nil
}

// triple resolves a compatibility request against the universe.
func (m *Model) triple(principal, action, resource string) (string, string, string, error) {
	p, ok := m.principals[principal]
	if !ok {
		return "", "", "", &UnmodeledError{Reason: fmt.Sprintf("principal %q not present in the snapshot's policy universe", principal)}
	}
	a, ok := m.actions[action]
	if !ok {
		return "", "", "", &UnmodeledError{Reason: fmt.Sprintf("action %q not present in the snapshot's action universe", action)}
	}
	r, ok := m.resources[resource]
	if !ok {
		return "", "", "", &UnmodeledError{Reason: fmt.Sprintf("resource %q not present in the snapshot's resource universe", resource)}
	}
	return p, a, r, nil
}

// grantTerm is true when principal may perform some known action on
// resource under access. A principal outside the universe is never granted.
func (m *Model) grantTerm(principal, resource string, suppressed map[int]bool, same string) string {
	p, ok := m.principals[principal]
	if !ok {
		return "false"
	}
	actions := make([]string, 0, len(m.actions))
	for _, a := range sortedKeys(m.actions) {
		actions = append(actions, m.accessAt(suppressed, p, m.actions[a], resource, same))
	}
	return or(actions...)
}

// chainTerm is true when every hop of chain is allowed (each principal
// may sts:AssumeRole on the next role) and the last principal may act on
// resource, with the suppressed statements left out.
func (m *Model) chainTerm(chain []string, resource string, suppressed map[int]bool, same string) string {
	terms := make([]string, 0, len(chain))
	for i := 0; i+1 < len(chain); i++ {
		p, okP := m.principals[chain[i]]
		role, okR := m.resources[chain[i+1]]
		a, okA := m.actions[assumeRole]
		if !okP || !okR || !okA {
			return "false"
		}
		terms = append(terms, m.accessAt(suppressed, p, a, role, same))
	}
	terms = append(terms, m.grantTerm(chain[len(chain)-1], resource, suppressed, same))
	return and(terms...)
}

// anyChain is true when the resource is reachable through any chain.
func (m *Model) anyChain(chains [][]string, resource string, suppressed map[int]bool, same string) string {
	terms := make([]string, len(chains))
	for i, chain := range chains {
		terms[i] = m.chainTerm(chain, resource, suppressed, same)
	}
	return or(terms...)
}

// identityModeled names identity policies in the coverage header, with
// the account rule they are modeled under.
const identityModeled = "identity_policy(same_account_allow,cross_account_needs_resource_policy)"

// cannotTell is the label of the check that asks whether the answer
// depends on an account the snapshot does not record. Its wording says
// what Stave cannot determine, why, and how to fix it.
func cannotTell(resource, principal string) string {
	return fmt.Sprintf("Stave can't tell whether %s is in the same account as %s: its ARN has no account ID "+
		"and the snapshot records none at storage.account (record it there to decide) "+
		"| sat = cannot determine: an identity policy permits this only if they share an account, "+
		"unsat = the account does not change the answer above", resource, principal)
}

// accessAt is the access term for one request, with the suppressed
// statements left out; with none suppressed it calls the access function.
func (m *Model) accessAt(suppressed map[int]bool, p, a, r, same string) string {
	if len(suppressed) == 0 {
		return call("access", p, a, r, same)
	}
	allows, denies := m.split(suppressed)
	return and(or(callAll(allows, p, a, r, same)...), not(or(callAll(denies, p, a, r, same)...)))
}

func call(fn, p, a, r, same string) string {
	return "(" + fn + " " + p + " " + a + " " + r + " " + same + ")"
}

func callAll(fns []string, p, a, r, same string) []string {
	out := make([]string, len(fns))
	for i, fn := range fns {
		out[i] = call(fn, p, a, r, same)
	}
	return out
}

// split returns the statement symbols of Allow and Deny statements,
// leaving out the suppressed ones.
func (m *Model) split(suppressed map[int]bool) (allows, denies []string) {
	for i := range m.stmts {
		if suppressed[i] {
			continue
		}
		switch m.stmts[i].effect {
		case "Allow":
			allows = append(allows, stmtSymbol(i))
		case "Deny":
			denies = append(denies, stmtSymbol(i))
		}
	}
	return allows, denies
}

func stmtSymbol(i int) string { return fmt.Sprintf("s%d", i) }

// enumerateChains lists role-assumption chains from the principal, up to
// reachabilityMaxHops, starting with the principal alone.
func (m *Model) enumerateChains(from string) [][]string {
	chains := [][]string{{from}}
	visited := map[string]bool{from: true}
	frontier := []string{from}
	for hop := 0; hop < reachabilityMaxHops; hop++ {
		var next []string
		for _, current := range frontier {
			for _, e := range m.trustEdges {
				if e.assumer != current || visited[e.assumee] {
					continue
				}
				visited[e.assumee] = true
				for _, base := range chains {
					if base[len(base)-1] != current {
						continue
					}
					chains = append(chains, append(slices.Clone(base), e.assumee))
				}
				next = append(next, e.assumee)
			}
		}
		if len(next) == 0 {
			break
		}
		frontier = next
	}
	return chains
}

// declarePolicyModel writes the sorts, constants, request variables, one
// define-fun per statement and the combined access term.
func (m *Model) declarePolicyModel(d *doc) {
	d.line("(declare-sort Principal 0)")
	d.line("(declare-sort Action 0)")
	d.line("(declare-sort Resource 0)")
	for _, set := range []struct {
		universe map[string]string
		sort     string
	}{{m.principals, "Principal"}, {m.actions, "Action"}, {m.resources, "Resource"}} {
		for _, k := range sortedKeys(set.universe) {
			d.line(fmt.Sprintf("(declare-const %s %s)", set.universe[k], set.sort))
		}
		d.distinct(set.universe)
	}
	d.line("(declare-const " + evalPrincipal + " Principal)")
	d.line("(declare-const " + evalAction + " Action)")
	d.line("(declare-const " + evalResource + " Resource)")
	params := fmt.Sprintf("((%s Principal) (%s Action) (%s Resource) (%s Bool))", paramPrincipal, paramAction, paramResource, paramSameAccount)
	for i, s := range m.stmts {
		d.comment(fmt.Sprintf("%s = %s (%s)", stmtSymbol(i), s.assertionName, s.effect))
		d.line(fmt.Sprintf("(define-fun %s %s Bool %s)", stmtSymbol(i), params, s.match))
	}
	allows, denies := m.split(nil)
	pa := []string{paramPrincipal, paramAction, paramResource, paramSameAccount}
	d.line("(define-fun access " + params + " Bool " +
		and(or(callAll(allows, pa[0], pa[1], pa[2], pa[3])...), not(or(callAll(denies, pa[0], pa[1], pa[2], pa[3])...))) + ")")
}

// distinct asserts that every constant of universe names a different
// value. Without it a solver may make two ARNs equal and report one
// principal permitted by another's grant.
func (d *doc) distinct(universe map[string]string) {
	if len(universe) < 2 {
		return
	}
	syms := make([]string, 0, len(universe))
	for _, k := range sortedKeys(universe) {
		syms = append(syms, universe[k])
	}
	d.line("(assert (distinct " + strings.Join(syms, " ") + "))")
}

// doc is an error-sticky SMT-LIB line writer.
type doc struct {
	w   *bufio.Writer
	err error
}

func (d *doc) line(s string) {
	if d.err == nil {
		_, d.err = d.w.WriteString(s + "\n")
	}
}

// comment writes s as one SMT-LIB comment line. Snapshot text can reach
// it, so line breaks are flattened: a newline would end the comment and
// turn the rest into solver input.
func (d *doc) comment(s string) { d.line("; " + oneLine(s)) }

func (d *doc) header(query string, modeled, notModeled []string) {
	d.comment("Stave SMT-LIB query: " + query)
	d.comment("Pipe into any SMT-LIB v2 solver, e.g. stave-reason export smt ... | z3 -in")
	d.comment("Each (check-sat) is preceded by an (echo) label that says what sat and unsat mean.")
	d.comment("model coverage")
	d.comment("  modeled: " + strings.Join(modeled, ", "))
	d.comment("  not modeled: " + strings.Join(notModeled, ", "))
	d.line("(set-option :produce-models true)")
}

// check writes one labelled, self-contained check-sat block.
func (d *doc) check(label string, assertions ...string) {
	d.line("(push 1)")
	for _, a := range assertions {
		d.line("(assert " + a + ")")
	}
	d.line("(echo " + smtlib.Quote(oneLine(label)) + ")")
	d.line("(check-sat)")
	d.line("(pop 1)")
}

func (d *doc) flush() error {
	if d.err != nil {
		return fmt.Errorf("smtquery: write: %w", d.err)
	}
	if err := d.w.Flush(); err != nil {
		return fmt.Errorf("smtquery: write: %w", err)
	}
	return nil
}

func oneLine(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
}
