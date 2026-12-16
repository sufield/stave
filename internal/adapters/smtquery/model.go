// Package smtquery writes Stave's IAM queries (compatibility,
// reachability, conflict, choke-point, invariant) as SMT-LIB v2 text.
//
// Stave never runs a solver. The text this package writes is piped by
// the user into any SMT-LIB v2 solver (z3 -in, cvc5, yices-smt2), and
// every (check-sat) is preceded by an (echo) label so the solver's
// output explains itself.
package smtquery

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/sufield/stave/internal/core/smtlib"
)

// Model is the SMT-LIB form of one Stave assessment's policies.
type Model struct {
	// principals, actions and resources map each literal from the
	// snapshot to its SMT-LIB constant symbol.
	principals map[string]string
	actions    map[string]string
	resources  map[string]string

	stmts      []statement
	trustEdges []trustEdge
	invariants map[string]InvariantDefinition

	// resourceAccounts maps a resource whose ARN has no account to the
	// account the snapshot records for it.
	resourceAccounts map[string]string
	// identityAllows is true when some identity policy has an Allow
	// statement, so a resource of unknown account can change an answer.
	identityAllows bool
}

// statement is one policy statement as a Boolean SMT-LIB term over the
// parameters p, a and r (principal, action, resource) of its define-fun,
// so the same statement can be checked for each hop of a role chain.
type statement struct {
	assertionName string
	effect        string
	match         string
}

type trustEdge struct {
	assumer string
	assumee string
}

const (
	// Free request variables, for queries over any request (conflict).
	evalPrincipal = "eval_principal"
	evalAction    = "eval_action"
	evalResource  = "eval_resource"

	// Parameters of each statement's and access's define-fun.
	paramPrincipal = "p"
	paramAction    = "a"
	paramResource  = "r"
	// paramSameAccount is true when a resource whose account the
	// snapshot does not record is assumed to share the principal's
	// account. Queries answer with it false, then ask whether making it
	// true changes the answer.
	paramSameAccount = "u"

	// assumeRole is the action each hop of a role chain is checked for.
	assumeRole = "sts:AssumeRole"
)

// Compile turns the exports into a Model. It fails when a snapshot value
// cannot be written as an SMT-LIB symbol, rather than emit solver input
// that a crafted name could break.
func Compile(exports *Exports) (*Model, error) {
	if exports == nil {
		return nil, errors.New("smtquery: exports is nil")
	}
	m := &Model{
		principals: map[string]string{},
		actions:    map[string]string{},
		resources:  map[string]string{},
		invariants: map[string]InvariantDefinition{},
	}
	if exports.Policies != nil {
		m.resourceAccounts = exports.Policies.ResourceAccounts
	}
	if err := m.collectUniverse(exports); err != nil {
		return nil, err
	}
	m.compilePolicies(exports.Policies)
	m.compileRelationships(exports.Policies)
	if exports.Invariants != nil {
		for _, def := range exports.Invariants.Invariants {
			m.invariants[def.ID] = def
		}
	}
	return m, nil
}

func (m *Model) collectUniverse(exports *Exports) error {
	var bad []string
	add := func(into map[string]string, prefix string) func(string) {
		return func(v string) {
			if v == "" || v == "*" {
				return
			}
			if _, ok := into[v]; ok {
				return
			}
			name := prefix + v
			if !smtlib.SymbolRepresentable(name) {
				bad = append(bad, v)
				return
			}
			into[v] = smtlib.Symbol(name)
		}
	}
	addPrincipalRaw := add(m.principals, "p:")
	addPrincipal := func(v string) { addPrincipalRaw(principalKey(v)) }
	addAction := add(m.actions, "a:")
	addResource := add(m.resources, "r:")

	walkDoc := func(stmts []PolicyStatement, sourceAsset string) {
		addResource(sourceAsset)
		for i := range stmts {
			s := &stmts[i]
			for _, p := range s.Principals {
				addPrincipal(p)
			}
			for _, p := range s.NotPrincipals {
				addPrincipal(p)
			}
			for _, a := range s.Actions {
				addAction(a)
			}
			for _, a := range s.NotActions {
				addAction(a)
			}
			for _, r := range s.Resources {
				addResource(r)
			}
			for _, r := range s.NotResources {
				addResource(r)
			}
		}
	}
	if pol := exports.Policies; pol != nil {
		for i := range pol.ResourcePolicies {
			walkDoc(pol.ResourcePolicies[i].Statements, pol.ResourcePolicies[i].SourceAssetID)
		}
		for i := range pol.KMSKeyPolicies {
			walkDoc(pol.KMSKeyPolicies[i].Statements, pol.KMSKeyPolicies[i].SourceAssetID)
		}
		if len(pol.TrustPolicies) > 0 || len(pol.AssetRelationships) > 0 {
			addAction(assumeRole) // every chain hop is checked for it
		}
		for i := range pol.IdentityPolicies {
			walkDoc(pol.IdentityPolicies[i].Statements, "")
			addPrincipal(pol.IdentityPolicies[i].SourceAssetID)
		}
		for i := range pol.TrustPolicies {
			walkDoc(pol.TrustPolicies[i].Statements, pol.TrustPolicies[i].SourceAssetID)
			addPrincipal(pol.TrustPolicies[i].SourceAssetID)
		}
		for _, edge := range pol.AssetRelationships {
			addPrincipal(edge.FromAssetID)
			addResource(edge.ToAssetID)
		}
	}
	if exports.Graph != nil {
		for i := range exports.Graph.Assets {
			addResource(exports.Graph.Assets[i].ID)
		}
	}
	if len(bad) > 0 {
		return fmt.Errorf("smtquery: %d snapshot value(s) contain '|' or '\\' and cannot be written as SMT-LIB symbols, first: %q", len(bad), bad[0])
	}
	return nil
}

func (m *Model) compilePolicies(p *PolicyExport) {
	if p == nil {
		return
	}
	for _, docs := range [][]PolicyDocument{p.ResourcePolicies, p.KMSKeyPolicies} {
		for i := range docs {
			doc := &docs[i]
			for j := range doc.Statements {
				name := fmt.Sprintf("policy:%s|%s|%s|%d", doc.SourceAssetID, doc.PolicyType, doc.Statements[j].Sid, j)
				scope := scopeResources
				if doc.PolicyType == "kms_key" {
					scope = scopeOwner
				}
				m.appendStatement(&doc.Statements[j], doc.SourceAssetID, name, scope, "")
			}
		}
	}
	trusted := m.trustedRoles(p.TrustPolicies)
	for i := range p.IdentityPolicies {
		m.compileIdentityPolicy(&p.IdentityPolicies[i], trusted)
	}
	for i := range p.TrustPolicies {
		doc := &p.TrustPolicies[i]
		for j := range doc.Statements {
			stmt := &doc.Statements[j]
			name := fmt.Sprintf("trust:%s|%s|%d", doc.SourceAssetID, stmt.Sid, j)
			m.appendStatement(stmt, doc.SourceAssetID, name, scopeTrust, "")
			for _, pr := range stmt.Principals {
				bare := principalKey(pr)
				if bare == "" || bare == "*" {
					continue
				}
				m.trustEdges = append(m.trustEdges, trustEdge{assumer: bare, assumee: doc.SourceAssetID})
			}
		}
	}
}

func (m *Model) compileRelationships(p *PolicyExport) {
	if p == nil {
		return
	}
	for _, e := range p.AssetRelationships {
		if e.Relationship == "assumes" {
			m.trustEdges = append(m.trustEdges, trustEdge{assumer: principalKey(e.FromAssetID), assumee: e.ToAssetID})
		}
	}
}

// resourceScope says what a statement's Resource element can name.
type resourceScope int

const (
	// scopeResources: the Resource element, matched against every resource.
	scopeResources resourceScope = iota
	// scopeTrust: a role trust document; with no Resource it governs
	// assuming that role.
	scopeTrust
	// scopeOwner: a KMS key policy, whose Resource ("*" or the key's own
	// ARN) always means the key the policy is attached to.
	scopeOwner
)

// trustedRoles is a term true when the request assumes a role that has a
// trust policy. Assuming a role always needs its trust policy, so an
// identity-policy Allow never grants that alone.
func (m *Model) trustedRoles(docs []TrustDocument) string {
	a, ok := m.actions[assumeRole]
	if !ok {
		return ""
	}
	var roles []string
	for i := range docs {
		if c, ok := m.resources[docs[i].SourceAssetID]; ok {
			roles = append(roles, eq(paramResource, c))
		}
	}
	if len(roles) == 0 {
		return ""
	}
	return and(eq(paramAction, a), or(roles...))
}

// compileIdentityPolicy adds an identity policy's statements, each
// applying to the identity that carries the policy. An Allow grants only
// on resources in that identity's account (across accounts AWS also
// requires the resource's own policy, which is modeled separately), and
// never the assumption of a role that has a trust policy, which that
// trust policy decides. A Deny applies whatever the account.
func (m *Model) compileIdentityPolicy(doc *PolicyDocument, trusted string) {
	owner := principalKey(doc.SourceAssetID)
	for j := range doc.Statements {
		stmt := doc.Statements[j]
		stmt.Principals, stmt.NotPrincipals = []string{owner}, nil
		name := fmt.Sprintf("identity:%s|%s|%d", doc.SourceAssetID, stmt.Sid, j)
		account := ""
		if stmt.Effect == "Allow" {
			m.identityAllows = true
			account = m.sameAccountTerm(arnAccount(owner))
			if trusted != "" {
				account = and(account, not(trusted))
			}
		}
		m.appendStatement(&stmt, "", name, scopeResources, account)
	}
}

// sameAccountTerm is true when the resource parameter is in account, or
// its account is unknown and the same-account parameter assumes it is.
func (m *Model) sameAccountTerm(account string) string {
	if account == "" {
		return "false"
	}
	var same, unknown []string
	for _, lit := range sortedKeys(m.resources) {
		switch m.resourceAccount(lit) {
		case account:
			same = append(same, eq(paramResource, m.resources[lit]))
		case "":
			unknown = append(unknown, eq(paramResource, m.resources[lit]))
		}
	}
	if len(unknown) == 0 {
		return or(same...)
	}
	return or(append(same, and(paramSameAccount, or(unknown...)))...)
}

// resourceAccount is the account that owns a resource: from its ARN, or
// for an ARN without one (S3) from what the snapshot records for the
// resource or, for an object ARN, its bucket. Empty when unknown.
func (m *Model) resourceAccount(lit string) string {
	if a := arnAccount(lit); a != "" {
		return a
	}
	if a := m.resourceAccounts[lit]; a != "" {
		return a
	}
	if bucket, _, ok := strings.Cut(lit, "/"); ok && strings.HasPrefix(lit, "arn:aws:s3:::") {
		return m.resourceAccounts[bucket]
	}
	return ""
}

// accountUnknown reports whether an identity-policy Allow could grant on
// resource only if it shares the principal's account, which the snapshot
// does not say.
func (m *Model) accountUnknown(resource string) bool {
	return m.identityAllows && m.resourceAccount(resource) == ""
}

// arnAccount is the account field of an ARN, empty when it has none.
func arnAccount(arn string) string {
	parts := strings.SplitN(arn, ":", 6)
	if len(parts) < 6 || parts[0] != "arn" {
		return ""
	}
	return parts[4]
}

func (m *Model) appendStatement(stmt *PolicyStatement, sourceAsset, assertionName string, scope resourceScope, account string) {
	terms := []string{
		m.matchSet(paramPrincipal, stmt.Principals, stmt.NotPrincipals),
		m.matchActionSet(stmt.Actions, stmt.NotActions),
		m.matchResourceSet(stmt.Resources, stmt.NotResources, sourceAsset, scope),
		compileConditions(stmt.Conditions),
	}
	if account != "" {
		terms = append(terms, account)
	}
	match := and(terms...)
	m.stmts = append(m.stmts, statement{assertionName: assertionName, effect: stmt.Effect, match: match})
}

func (m *Model) matchSet(sym string, allow, deny []string) string {
	allowMatch := m.matchPrincipals(sym, allow)
	if len(deny) == 0 {
		return allowMatch
	}
	return and(allowMatch, not(m.matchPrincipals(sym, deny)))
}

func (m *Model) matchPrincipals(sym string, refs []string) string {
	if len(refs) == 0 {
		return "true"
	}
	for _, p := range refs {
		if principalKey(p) == "*" {
			return "true"
		}
	}
	var terms []string
	for _, p := range refs {
		if c, ok := m.principals[principalKey(p)]; ok {
			terms = append(terms, eq(sym, c))
		}
	}
	return or(terms...)
}

func (m *Model) matchActionSet(allow, deny []string) string {
	allowMatch := matchPatterns(paramAction, allow, m.actions)
	if len(deny) == 0 {
		return allowMatch
	}
	return and(allowMatch, not(matchPatterns(paramAction, deny, m.actions)))
}

func (m *Model) matchResourceSet(allow, deny []string, sourceAsset string, scope resourceScope) string {
	if scope == scopeOwner || (scope == scopeTrust && len(allow) == 0) {
		c, ok := m.resources[sourceAsset]
		if !ok {
			return "true"
		}
		return eq(paramResource, c)
	}
	allowMatch := matchPatterns(paramResource, allow, m.resources)
	if len(deny) == 0 {
		return allowMatch
	}
	return and(allowMatch, not(matchPatterns(paramResource, deny, m.resources)))
}

// matchPatterns is true when sym equals any universe member matched by
// one of the patterns; "*" matches everything, an empty list matches all.
func matchPatterns(sym string, refs []string, universe map[string]string) string {
	if len(refs) == 0 {
		return "true"
	}
	if slices.Contains(refs, "*") {
		return "true"
	}
	var terms []string
	for _, pattern := range refs {
		for _, literal := range sortedKeys(universe) {
			if matchPattern(literal, pattern) {
				terms = append(terms, eq(sym, universe[literal]))
			}
		}
	}
	return or(terms...)
}

// compileConditions models every IAM condition as true: the supported
// operators are accepted without value reasoning and the rest are not
// modeled. Either way the statement is not narrowed.
func compileConditions(_ []Condition) string {
	return "true"
}

// matchPattern reports whether value matches an IAM-style pattern with
// '*' wildcards.
func matchPattern(value, pattern string) bool {
	if pattern == "*" || value == pattern {
		return true
	}
	if !strings.Contains(pattern, "*") {
		return false
	}
	idx := strings.Index(pattern, "*")
	prefix, suffix := pattern[:idx], pattern[idx+1:]
	if !strings.HasPrefix(value, prefix) {
		return false
	}
	if suffix == "" {
		return true
	}
	if strings.Contains(suffix, "*") {
		cursor := 0
		for _, part := range strings.Split(pattern, "*") {
			if part == "" {
				continue
			}
			i := strings.Index(value[cursor:], part)
			if i < 0 {
				return false
			}
			cursor += i + len(part)
		}
		return true
	}
	return strings.HasSuffix(value, suffix)
}

// principalKey is the universe key for a principal reference: the
// category prefix ("AWS:") dropped, and a bare 12-digit account ID
// written as that account's root ARN, which IAM treats as the same
// principal. Distinct keys get distinct constants (see
// declarePolicyModel), so both spellings must share one key.
func principalKey(p string) string {
	p = stripCategoryPrefix(p)
	if len(p) == 12 && strings.Trim(p, "0123456789") == "" {
		return "arn:aws:iam::" + p + ":root"
	}
	return p
}

func stripCategoryPrefix(p string) string {
	for _, prefix := range []string{"AWS:", "Service:", "Federated:", "CanonicalUser:"} {
		if len(p) > len(prefix) && p[:len(prefix)] == prefix {
			return p[len(prefix):]
		}
	}
	return p
}

func eq(a, b string) string { return "(= " + a + " " + b + ")" }
func not(a string) string   { return "(not " + a + ")" }

func or(terms ...string) string {
	switch len(terms) {
	case 0:
		return "false"
	case 1:
		return terms[0]
	}
	return "(or " + strings.Join(terms, " ") + ")"
}

func and(terms ...string) string {
	switch len(terms) {
	case 0:
		return "true"
	case 1:
		return terms[0]
	}
	return "(and " + strings.Join(terms, " ") + ")"
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}
