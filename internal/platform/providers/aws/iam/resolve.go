package iam

import (
	"fmt"
	"path"
	"reflect"
	"slices"
	"strings"

	coreiam "github.com/sufield/stave/internal/core/iam"
)

// PrivilegeLevel classifies the resolved effective permission set.
type PrivilegeLevel string

const (
	PrivilegeLevelUnknown  PrivilegeLevel = "unknown"
	PrivilegeLevelNone     PrivilegeLevel = "none"
	PrivilegeLevelLimited  PrivilegeLevel = "limited"
	PrivilegeLevelStandard PrivilegeLevel = "standard"
	PrivilegeLevelElevated PrivilegeLevel = "elevated"
	PrivilegeLevelAdmin    PrivilegeLevel = "admin"
)

// ActionGrant represents a resolved allowed (or denied) action
// with its source. Used uniformly for the Allow side
// (EffectiveAllow) and the Deny side (ExplicitDeny) of resolution.
//
// Conditions carries the raw Condition block from the originating
// statement, when present. nil means an unconditioned grant; a
// non-empty value means the grant is scoped to a subset of
// principals/contexts and consumers must respect that scope.
//
// Iter 7 (scoped Deny): the Deny-coverage check honors Conditions.
// Pre-Iter-7 the field was unused, so existing call sites that
// emit ActionGrant literals without it default to nil — which is
// the correct fallback for unconditioned grants and identical to
// pre-Iter-7 behavior.
type ActionGrant struct {
	Action       string
	NotActions   []string // inverse of Action; mutually exclusive with Action
	Resource     string
	NotResources []string // inverse of Resource; mutually exclusive with Resource
	Source       string   // policy ARN or description
	Conditions   any      // raw Condition block from the Statement; nil = unconditioned.
}

// ResolvedPermissions is the output of the policy resolution algorithm.
type ResolvedPermissions struct {
	PrincipalARN      string
	EffectiveAllow    []ActionGrant
	ExplicitDeny      []ActionGrant
	SCPBlocked        []string // actions blocked by SCP ceiling
	BoundaryBlocked   []string // actions blocked by boundary ceiling
	PrivilegeLevel    PrivilegeLevel
	IsAdmin           bool
	BoundaryEffective bool // true if boundary meaningfully constrains
	Incomplete        bool
	IncompleteReasons []string
	// PoliciesCollected is true when the snapshot holds the principal's
	// identity policies (identity.policies_json, parsed). Projections
	// derived from the policies are written only then.
	PoliciesCollected bool

	// layers holds the policies that Resolve was given, so that a projection
	// can ask about one action. layersUnreadable is true when one of them is
	// missing its document or can't be parsed.
	layers           policyLayers
	layersUnreadable bool

	// Risk profile from sensitive action registry.
	RiskProfile RiskProfile

	// Iteration 2: resource-based policy grants
	ResourcePolicyGrants []ResourcePolicyGrant

	// Iteration 3: transitive role chain resolution
	RoleChains         []RoleChain
	MaxChainDepthVal   int
	HasTransitiveAdmin bool
}

// ResolutionInput holds the policy data for a single principal.
type ResolutionInput struct {
	PrincipalARN     string
	IdentityPolicies []PolicyDocument // managed + inline + group
	SCPHierarchy     []PolicyDocument // ordered root → account; nil = absent
	SCPPresent       bool             // false = absent from snapshot (incomplete)
	BoundaryPolicy   *PolicyDocument  // nil = no boundary attached
	BoundaryPresent  bool             // true = boundary exists but doc may be nil
	// MalformedLayers names policy layers that were PRESENT but failed to parse
	// (e.g. "identity policies", "scp", "boundary"). A malformed layer must NOT
	// be silently dropped — that under-scopes effective permissions. Resolve
	// folds this into Incomplete so downstream treats the result conservatively.
	MalformedLayers []string
}

// Resolve computes net effective permissions for a principal by applying
// all four policy layers: explicit denies, SCP ceiling, permission
// boundary ceiling, and identity-based allows.
//
// Known limitation: VPC endpoint policies are not modeled. These
// restrict which actions can transit a specific VPC endpoint,
// further constraining effective permissions below what the four
// layers here compute. Modeling them requires network topology
// (which endpoint a principal's traffic traverses), which is
// outside the scope of static snapshot analysis.
//
// Session policies (inline policies passed at assume-role time) are
// also out of scope. They are runtime constructs — the policy
// document is ephemeral and not captured in configuration snapshots.
//
// This is a pure function with no side effects.
func Resolve(input ResolutionInput) ResolvedPermissions {
	result := ResolvedPermissions{
		PrincipalARN:      input.PrincipalARN,
		PoliciesCollected: len(input.IdentityPolicies) > 0,
	}

	result.layers = newPolicyLayers(input)
	result.layersUnreadable = len(input.MalformedLayers) > 0 ||
		(input.BoundaryPresent && input.BoundaryPolicy == nil)

	if checkInputCompleteness(input, &result) {
		return result
	}

	// Apply layers: effective = (identity ∩ scp ∩ boundary) - denies
	var effective []ActionGrant
	for _, grant := range result.layers.allows {
		net := result.layers.net(grant)
		if net.denied {
			result.ExplicitDeny = append(result.ExplicitDeny, grant)
		}
		if net.scpBlocked {
			result.SCPBlocked = append(result.SCPBlocked, grant.Action)
		}
		if net.boundaryBlocked {
			result.BoundaryBlocked = append(result.BoundaryBlocked, grant.Action)
		}
		effective = append(effective, net.left...)
	}

	result.EffectiveAllow = effective
	result.PrivilegeLevel, result.RiskProfile = classifyPrivilege(effective)
	result.IsAdmin = result.PrivilegeLevel == PrivilegeLevelAdmin

	// Determine if boundary is effective (blocks at least one action).
	if input.BoundaryPolicy != nil {
		result.BoundaryEffective = len(result.BoundaryBlocked) > 0 &&
			!isTriviallyBroadBoundary(input.BoundaryPolicy)
	} else {
		// No boundary attached — boundary has no effect. Reporting
		// "effective" here misled control evaluators into treating an
		// unbounded principal as bounded, suppressing legitimate
		// privilege-escalation findings.
		result.BoundaryEffective = false
	}

	return result
}

// policyLayers holds the grants of every policy layer of one principal. A nil
// ceiling means that there is none.
type policyLayers struct {
	allows, scp, boundary, denies []ActionGrant
}

func newPolicyLayers(input ResolutionInput) policyLayers {
	l := policyLayers{
		scp:      collectSCPCeiling(input.SCPHierarchy),
		boundary: collectBoundaryCeiling(input.BoundaryPolicy),
		denies:   collectExplicitDenies(input),
	}
	for _, doc := range input.IdentityPolicies {
		allows := doc.Allows()
		for i := range allows {
			l.allows = append(l.allows, expandGrants(allows[i], "identity-based")...)
		}
	}
	return l
}

// netGrant is what the other layers leave of one identity grant.
type netGrant struct {
	left                                []ActionGrant
	denied, scpBlocked, boundaryBlocked bool
}

func (l *policyLayers) net(grant ActionGrant) netGrant {
	var n netGrant
	if n.left = subtractDenies([]ActionGrant{grant}, l.denies); len(n.left) == 0 {
		n.denied = true
		return n
	}
	n.left, n.scpBlocked = narrowToCeiling(n.left, l.scp)
	n.left, n.boundaryBlocked = narrowToCeiling(n.left, l.boundary)
	if len(n.left) > 0 {
		// A Deny that is narrower than the grant can cover what is left of it.
		n.left = subtractDenies(n.left, l.denies)
		n.denied = len(n.left) == 0
	}
	return n
}

// allowsAction reports whether the principal may use the action on at least
// one resource, as far as the collected layers show.
func (l *policyLayers) allowsAction(action string) bool {
	for _, grant := range l.allows {
		if !grantCoversAction(grant, action) {
			continue
		}
		grant.Action, grant.NotActions = action, nil
		if len(l.net(grant).left) > 0 {
			return true
		}
	}
	return false
}

// allowsEscalation reports whether anything that is left of the grants
// includes an action that can raise privileges.
func (l *policyLayers) allowsEscalation() bool {
	for _, grant := range l.allows {
		for _, left := range l.net(grant).left {
			if sensitiveActions.HasPrivEsc(left.Action) {
				return true
			}
		}
	}
	return false
}

// narrowToCeiling keeps the part of each grant that the ceiling allows too, and
// reports whether that is less than the grants. A nil ceiling keeps everything.
func narrowToCeiling(grants, ceiling []ActionGrant) ([]ActionGrant, bool) {
	if ceiling == nil {
		return grants, false
	}
	var out []ActionGrant
	blocked := false
	for _, grant := range grants {
		var parts []ActionGrant
		whole := false
		for _, allowed := range ceiling {
			part, ok := intersectGrant(grant, allowed)
			if !ok {
				continue
			}
			if whole = reflect.DeepEqual(part, grant); whole {
				parts = []ActionGrant{grant}
				break
			}
			parts = append(parts, part)
		}
		blocked = blocked || !whole
		out = append(out, parts...)
	}
	return out, blocked
}

// subtractDenies removes what the Denies cover. A Deny with NotAction or
// NotResource leaves the part that it names. A Deny that covers only a part of
// a grant leaves the grant as it is, because a grant can't hold an exception;
// allowsAction asks about one action, so it isn't affected.
func subtractDenies(grants, denies []ActionGrant) []ActionGrant {
	for _, deny := range denies {
		if denyHasNarrowingConditions(deny.Conditions) {
			continue
		}
		var out []ActionGrant
		for _, grant := range grants {
			if !grantCoversAction(deny, grant.Action) || !grantCoversResource(deny, grant.Resource) {
				out = append(out, grant)
				continue
			}
			for _, action := range deny.NotActions {
				if part, ok := intersectGrant(grant, ActionGrant{Action: action, Resource: "*"}); ok {
					out = append(out, part)
				}
			}
			for _, resource := range deny.NotResources {
				if part, ok := intersectGrant(grant, ActionGrant{Action: "*", Resource: resource}); ok {
					out = append(out, part)
				}
			}
		}
		grants = out
	}
	return grants
}

func checkInputCompleteness(input ResolutionInput, result *ResolvedPermissions) bool {
	if len(input.MalformedLayers) > 0 {
		result.Incomplete = true
		result.IncompleteReasons = append(result.IncompleteReasons,
			"policy layer(s) present but unparseable: "+strings.Join(input.MalformedLayers, ", "))
	}
	if !input.SCPPresent {
		result.Incomplete = true
		result.IncompleteReasons = append(result.IncompleteReasons,
			"org.scp_hierarchy absent from snapshot")
	}
	if input.BoundaryPresent && input.BoundaryPolicy == nil {
		result.Incomplete = true
		result.IncompleteReasons = append(result.IncompleteReasons,
			"permission boundary policy document absent from snapshot")
	}
	if result.Incomplete {
		result.PrivilegeLevel = PrivilegeLevelUnknown
		return true
	}
	return false
}

// collectSCPCeiling computes the intersection of allowed actions
// across the SCP hierarchy. An action must be allowed by EVERY SCP
// in the chain — the previous flat-append shape produced the union,
// which let an action survive the ceiling whenever ANY SCP allowed
// it (a privilege-escalation hazard). An empty hierarchy (no org)
// means no ceiling; an empty intersection means everything is denied.
func collectSCPCeiling(scps []PolicyDocument) []ActionGrant {
	if len(scps) == 0 {
		return nil // nil means no ceiling
	}
	// Seed the ceiling with the first SCP's allows.
	ceiling := scpAllowGrants(scps[0])
	for i := 1; i < len(scps); i++ {
		next := scpAllowGrants(scps[i])
		ceiling = intersectGrants(ceiling, next)
		if len(ceiling) == 0 {
			// Once the intersection is empty, no later SCP can
			// add anything back — a deny-by-omission is the SCP
			// chain's strongest possible verdict.
			//
			// Return a non-nil empty slice, NOT nil. nil means
			// "no ceiling, everything passes" to narrowToCeiling;
			// an empty-but-present ceiling must DENY everything.
			// Returning nil here let an action survive a chain
			// that allowed nothing in common — the exact
			// privilege-escalation hazard this intersection guards.
			return emptyCeiling()
		}
	}
	if len(ceiling) == 0 {
		// The hierarchy was present (len(scps) > 0) but its
		// running allow set is empty — same deny-everything verdict
		// as the in-loop collapse above. Never return nil here.
		return emptyCeiling()
	}
	return ceiling
}

// emptyCeiling is a non-nil, zero-length ActionGrant slice. It
// signals "a ceiling is present but admits no actions" — distinct
// from a nil ceiling, which means "no ceiling at all". narrowToCeiling
// reports false for every grant against it, denying everything.
func emptyCeiling() []ActionGrant {
	return []ActionGrant{}
}

// scpAllowGrants flattens an SCP's Allow statements into the
// (action, resource) grant pairs collectSCPCeiling intersects.
func scpAllowGrants(doc PolicyDocument) []ActionGrant {
	allows := doc.Allows()
	var out []ActionGrant
	for i := range allows {
		out = append(out, expandGrants(allows[i], "scp allow")...)
	}
	return out
}

// intersectGrants returns the grants allowed by BOTH inputs, honoring
// wildcard subsumption rather than exact (action, resource) equality. A
// grant from one side is in the intersection when the other side covers it
// under narrowToCeiling's wildcard semantics; the more specific of two
// overlapping grants is kept. This is what makes the AWS-default
// FullAWSAccess SCP behave correctly: {"*","*"} ∩ {s3:GetObject} =
// {s3:GetObject}, not the empty (deny-everything) set an exact-pair
// intersection produced. Two genuinely disjoint allow sets still intersect
// to empty.
func intersectGrants(a, b []ActionGrant) []ActionGrant {
	if len(a) == 0 || len(b) == 0 {
		return nil
	}
	var out []ActionGrant
	seen := make(map[string]struct{})
	for _, ga := range a {
		for _, gb := range b {
			part, ok := intersectGrant(ga, gb)
			if !ok {
				continue
			}
			part.Source = ""
			k := fmt.Sprintf("%q", []any{part.Action, part.NotActions, part.Resource, part.NotResources})
			if _, dup := seen[k]; !dup {
				seen[k] = struct{}{}
				out = append(out, part)
			}
		}
	}
	return out
}

// intersectGrant returns the part of a that b allows too, or false if they have
// nothing in common. It can return more than the exact part, never less.
func intersectGrant(a, b ActionGrant) (ActionGrant, bool) {
	var ok bool
	out := a
	if out.Action, out.NotActions, ok = intersectSide(a.Action, a.NotActions, b.Action, b.NotActions, intersectAction, actionMatches); !ok {
		return ActionGrant{}, false
	}
	if out.Resource, out.NotResources, ok = intersectSide(a.Resource, a.NotResources, b.Resource, b.NotResources, intersectResource, resourceMatches); !ok {
		return ActionGrant{}, false
	}
	return out, true
}

// intersectSide intersects two patterns, each given either as the pattern or as
// the list of what it leaves out.
func intersectSide(
	a string, notA []string, b string, notB []string,
	intersect func(a, b string) (string, bool), matches func(pattern, target string) bool,
) (string, []string, bool) {
	leftOut := func(pattern string, not []string) bool {
		return slices.ContainsFunc(not, func(n string) bool { return matches(n, pattern) })
	}
	switch {
	case len(notA) > 0 && len(notB) > 0:
		return "", slices.Concat(notA, notB), true
	case len(notA) > 0:
		if b == "*" {
			return "", notA, true
		}
		return b, nil, !leftOut(b, notA)
	case len(notB) > 0:
		if a == "*" {
			return "", notB, true
		}
		return a, nil, !leftOut(a, notB)
	}
	if part, ok := intersect(a, b); ok {
		return part, nil, true
	}
	// With a wildcard inside, the patterns can overlap where neither covers
	// the other. Keep a, unless they already differ before the first wildcard.
	if hasInnerWildcard(a) || hasInnerWildcard(b) {
		if matches(a, b) {
			return b, nil, true
		}
		prefixA, prefixB := strings.ToLower(literalPrefix(a)), strings.ToLower(literalPrefix(b))
		n := min(len(prefixA), len(prefixB))
		return a, nil, prefixA[:n] == prefixB[:n]
	}
	return "", nil, false
}

func literalPrefix(pattern string) string {
	if i := strings.IndexAny(pattern, "*?"); i >= 0 {
		return pattern[:i]
	}
	return pattern
}

func hasInnerWildcard(pattern string) bool {
	return strings.ContainsAny(strings.TrimSuffix(pattern, "*"), "*?")
}

func intersectAction(p1, p2 string) (string, bool) {
	if p1 == "*" {
		return p2, true
	}
	if p2 == "*" {
		return p1, true
	}
	if strings.EqualFold(p1, p2) {
		return p1, true
	}
	p1Wild := len(p1) > 2 && p1[len(p1)-1] == '*'
	p2Wild := len(p2) > 2 && p2[len(p2)-1] == '*'
	if p1Wild && p2Wild {
		pref1 := p1[:len(p1)-1]
		pref2 := p2[:len(p2)-1]
		if len(pref1) >= len(pref2) && strings.HasPrefix(strings.ToLower(pref1), strings.ToLower(pref2)) {
			return p1, true
		}
		if len(pref2) >= len(pref1) && strings.HasPrefix(strings.ToLower(pref2), strings.ToLower(pref1)) {
			return p2, true
		}
		return "", false
	}
	if p1Wild {
		pref1 := p1[:len(p1)-1]
		if len(p2) >= len(pref1) && strings.EqualFold(p2[:len(pref1)], pref1) {
			return p2, true
		}
		return "", false
	}
	if p2Wild {
		pref2 := p2[:len(p2)-1]
		if len(p1) >= len(pref2) && strings.EqualFold(p1[:len(pref2)], pref2) {
			return p1, true
		}
		return "", false
	}
	return "", false
}

func intersectResource(r1, r2 string) (string, bool) {
	if r1 == "*" {
		return r2, true
	}
	if r2 == "*" {
		return r1, true
	}
	if r1 == r2 {
		return r1, true
	}
	r1Wild := len(r1) > 1 && r1[len(r1)-1] == '*'
	r2Wild := len(r2) > 1 && r2[len(r2)-1] == '*'
	if r1Wild && r2Wild {
		pref1 := r1[:len(r1)-1]
		pref2 := r2[:len(r2)-1]
		if strings.HasPrefix(pref1, pref2) {
			return r1, true
		}
		if strings.HasPrefix(pref2, pref1) {
			return r2, true
		}
		return "", false
	}
	if r1Wild {
		pref1 := r1[:len(r1)-1]
		if strings.HasPrefix(r2, pref1) {
			return r2, true
		}
		return "", false
	}
	if r2Wild {
		pref2 := r2[:len(r2)-1]
		if strings.HasPrefix(r1, pref2) {
			return r1, true
		}
		return "", false
	}
	return "", false
}

// collectBoundaryCeiling extracts the allowed actions from the permission
// boundary. nil boundary means no ceiling. A non-nil boundary with zero
// Allow statements returns emptyCeiling() (denies everything), matching
// AWS semantics where effective = identity ∩ boundary.
func collectBoundaryCeiling(boundary *PolicyDocument) []ActionGrant {
	if boundary == nil {
		return nil // nil means no ceiling
	}
	allows := boundary.Allows()
	var ceiling []ActionGrant
	for i := range allows {
		ceiling = append(ceiling, expandGrants(allows[i], "boundary allow")...)
	}
	if len(ceiling) == 0 {
		return emptyCeiling()
	}
	return ceiling
}

// collectExplicitDenies collects all Deny statements across all
// policy layers, preserving each statement's Condition block on
// the emitted ActionGrant tuples.
//
// Iter 7 (scoped Deny): conditions are now carried so the
// coverage check (subtractDenies) can recognize a Deny that
// is scoped to a subset of principals/contexts and decline to
// credit it as universally protective. Pre-Iter-7 the
// Action+Resource cross-product was emitted with no condition
// metadata, so a Deny with `Condition: aws:PrincipalOrgID =
// o-other-org` was treated as covering EVERY principal — false
// negatives for any caller in our org.
func collectExplicitDenies(input ResolutionInput) []ActionGrant {
	var denies []ActionGrant

	for _, doc := range input.IdentityPolicies {
		stmts := doc.Denies()
		for i := range stmts {
			denies = append(denies, expandDenyGrants(stmts[i], "identity-based deny")...)
		}
	}

	for _, doc := range input.SCPHierarchy {
		stmts := doc.Denies()
		for i := range stmts {
			denies = append(denies, expandDenyGrants(stmts[i], "scp deny")...)
		}
	}

	if input.BoundaryPolicy != nil {
		stmts := input.BoundaryPolicy.Denies()
		for i := range stmts {
			denies = append(denies, expandDenyGrants(stmts[i], "boundary deny")...)
		}
	}

	return denies
}

// A Deny with any Condition isn't credited as blocking: unless the condition
// is proven to hold for the principal (it can't be for keys such as
// aws:PrincipalOrgID or aws:SourceVpce), the path is reported. A wrong finding
// can be checked; a wrong pass stays hidden.
//
// denyHasNarrowingConditions reports whether the Condition block
// makes the Deny scope-narrowed below "every principal". Treats
// any non-empty condition block as narrowing — the v1
// conservative rule. The argument is `any` because the parsed
// Statement type stores the Condition field as the raw decoded
// JSON value (string-keyed map of operator → key → values).
//
// nil and empty maps return false (unconditioned Deny).
func denyHasNarrowingConditions(raw any) bool {
	if raw == nil {
		return false
	}
	m, ok := raw.(map[string]any)
	if !ok {
		// Non-map shape (string, slice, etc.) on a Condition
		// block is malformed AWS JSON. Conservative: treat as
		// narrowing rather than crash on unexpected input.
		return true
	}
	return len(m) > 0
}

// actionMatches checks if a pattern action covers a specific action.
// Supports * (all actions), service:* (all actions for a service) and
// wildcards inside the name.
func actionMatches(pattern, target string) bool {
	if pattern == "*" {
		return true
	}
	if strings.EqualFold(pattern, target) {
		return true
	}
	// service:* matches service:anything
	if len(pattern) > 2 && pattern[len(pattern)-1] == '*' {
		prefix := pattern[:len(pattern)-1]
		if len(target) >= len(prefix) && strings.EqualFold(target[:len(prefix)], prefix) {
			return true
		}
	}
	// A wildcard inside the name, as in iam:Get*Policy.
	ok, err := path.Match(strings.ToLower(pattern), strings.ToLower(target))
	return err == nil && ok
}

// resourceMatches checks if a pattern resource covers a specific resource.
func resourceMatches(pattern, target string) bool {
	if pattern == "*" {
		return true
	}
	if pattern == target {
		return true
	}
	// Simple suffix wildcard: arn:...:bucket/* matches arn:...:bucket/key
	if len(pattern) > 1 && pattern[len(pattern)-1] == '*' {
		prefix := pattern[:len(pattern)-1]
		if len(target) >= len(prefix) && target[:len(prefix)] == prefix {
			return true
		}
	}
	return false
}

// grantCoversAction reports whether a grant (allow or deny) covers a
// target action. For positive grants (Action set), delegates to
// actionMatches. For negative grants (NotActions set), the grant covers
// every action NOT matched by any NotAction entry.
func grantCoversAction(g ActionGrant, target string) bool {
	if len(g.NotActions) > 0 {
		for _, na := range g.NotActions {
			if actionMatches(na, target) {
				return false
			}
		}
		return true
	}
	return actionMatches(g.Action, target)
}

// grantCoversResource reports whether a grant covers a target resource.
func grantCoversResource(g ActionGrant, target string) bool {
	if len(g.NotResources) > 0 {
		for _, nr := range g.NotResources {
			if resourceMatches(nr, target) {
				return false
			}
		}
		return true
	}
	return resourceMatches(g.Resource, target)
}

// expandGrants converts a statement's Action/NotAction × Resource/NotResource
// into ActionGrant entries. Used for both Allow and Deny statements on the
// allow side (identity, SCP ceiling, boundary ceiling).
func expandGrants(stmt Statement, source string) []ActionGrant {
	actions := stmt.Action
	notActions := stmt.NotAction
	resources := stmt.Resource
	notResources := stmt.NotResource

	switch {
	case len(notActions) > 0 && len(notResources) > 0:
		return []ActionGrant{{
			NotActions:   notActions,
			NotResources: notResources,
			Source:       source,
		}}
	case len(notActions) > 0:
		out := make([]ActionGrant, 0, len(resources))
		for _, r := range resources {
			out = append(out, ActionGrant{NotActions: notActions, Resource: r, Source: source})
		}
		return out
	case len(notResources) > 0:
		out := make([]ActionGrant, 0, len(actions))
		for _, a := range actions {
			out = append(out, ActionGrant{Action: a, NotResources: notResources, Source: source})
		}
		return out
	default:
		out := make([]ActionGrant, 0, len(actions)*max(len(resources), 1))
		for _, a := range actions {
			for _, r := range resources {
				out = append(out, ActionGrant{Action: a, Resource: r, Source: source})
			}
		}
		return out
	}
}

// expandDenyGrants is like expandGrants but preserves the Condition
// block, which subtractDenies uses to detect scope-narrowed Denies.
func expandDenyGrants(stmt Statement, source string) []ActionGrant {
	actions := stmt.Action
	notActions := stmt.NotAction
	resources := stmt.Resource
	notResources := stmt.NotResource
	cond := stmt.Condition

	switch {
	case len(notActions) > 0 && len(notResources) > 0:
		return []ActionGrant{{
			NotActions:   notActions,
			NotResources: notResources,
			Source:       source,
			Conditions:   cond,
		}}
	case len(notActions) > 0:
		out := make([]ActionGrant, 0, len(resources))
		for _, r := range resources {
			out = append(out, ActionGrant{NotActions: notActions, Resource: r, Source: source, Conditions: cond})
		}
		return out
	case len(notResources) > 0:
		out := make([]ActionGrant, 0, len(actions))
		for _, a := range actions {
			out = append(out, ActionGrant{Action: a, NotResources: notResources, Source: source, Conditions: cond})
		}
		return out
	default:
		out := make([]ActionGrant, 0, len(actions)*max(len(resources), 1))
		for _, a := range actions {
			for _, r := range resources {
				out = append(out, ActionGrant{Action: a, Resource: r, Source: source, Conditions: cond})
			}
		}
		return out
	}
}

// isTriviallyBroadBoundary checks if a boundary allows everything
// (iam:* or *:* on Resource: *).
func isTriviallyBroadBoundary(boundary *PolicyDocument) bool {
	if boundary == nil {
		return false
	}
	allows := boundary.Allows()
	for i := range allows {
		for _, action := range allows[i].Action {
			for _, resource := range allows[i].Resource {
				if resource == "*" && (action == "*" || strings.EqualFold(action, "iam:*")) {
					return true
				}
			}
		}
	}
	return false
}

// RiskProfile summarizes the sensitive action categories present
// in a principal's effective permissions.
type RiskProfile struct {
	CredentialExposure int `json:"credential_exposure"`
	DataAccess         int `json:"data_access"`
	PrivEsc            int `json:"priv_esc"`
	ResourceExposure   int `json:"resource_exposure"`
	Discovery          int `json:"discovery"`
}

var sensitiveActions = coreiam.DefaultRegistry()

// classifyPrivilege determines the privilege level from the effective
// action set and computes the risk profile.
func classifyPrivilege(effective []ActionGrant) (PrivilegeLevel, RiskProfile) {
	if len(effective) == 0 {
		return PrivilegeLevelNone, RiskProfile{}
	}

	hasAdmin := false
	hasElevated := false
	hasBroadDataAccess := false
	serviceCount := make(map[string]struct{})
	var profile RiskProfile

	for _, grant := range effective {
		classifyGrant(grant, &profile, &hasAdmin, &hasElevated, &hasBroadDataAccess, serviceCount)
	}

	var level PrivilegeLevel
	switch {
	case hasAdmin:
		level = PrivilegeLevelAdmin
	case hasElevated:
		level = PrivilegeLevelElevated
	case len(serviceCount) > 2 || hasBroadDataAccess:
		level = PrivilegeLevelStandard
	default:
		level = PrivilegeLevelLimited
	}
	return level, profile
}

func classifyGrant(grant ActionGrant, profile *RiskProfile, hasAdmin, hasElevated, hasBroadDataAccess *bool, serviceCount map[string]struct{}) {
	action := strings.ToLower(grant.Action)
	for _, cat := range sensitiveActions.Classify(action) {
		switch cat {
		case coreiam.ActionCredentialExposure:
			profile.CredentialExposure++
		case coreiam.ActionDataAccess:
			profile.DataAccess++
		case coreiam.ActionPrivEsc:
			profile.PrivEsc++
		case coreiam.ActionResourceExposure:
			profile.ResourceExposure++
		case coreiam.ActionDiscovery:
			profile.Discovery++
		}
	}
	if len(grant.NotResources) == 0 && !isEffectivelyBroadResource(grant.Resource) {
		return
	}
	if len(grant.NotActions) > 0 {
		// Everything except a few actions: admin, unless those include the
		// IAM actions that change permissions.
		*hasAdmin = *hasAdmin || grantCoversAction(grant, "iam:CreatePolicyVersion")
		*hasElevated = true
		return
	}
	if action == "*" || action == "iam:*" || isIAMAdminAction(action) {
		*hasAdmin = true
	}
	if isElevatedAction(action) {
		*hasElevated = true
	}
	if !*hasElevated && sensitiveActions.HasCredentialExposure(action) {
		*hasElevated = true
	}
	if sensitiveActions.HasDataAccess(action) {
		*hasBroadDataAccess = true
	}
	if idx := strings.IndexByte(action, ':'); idx > 0 {
		serviceCount[action[:idx]] = struct{}{}
	}
}

// isIAMAdminAction reports whether an IAM action grants admin-level
// privilege when applied to a broad resource. Combines the registry's
// PrivEsc category for IAM-prefixed actions with iam:CreatePolicy
// (ResourceExposure in the registry but functionally admin on *).
// Excludes iam:PassRole and iam:CreateRole — those are elevated, not
// admin, because they require a second step (service trigger or trust
// policy) to gain the target role's permissions.
func isIAMAdminAction(action string) bool {
	if !strings.HasPrefix(action, "iam:") {
		return false
	}
	if action == "iam:passrole" || action == "iam:createrole" {
		return false
	}
	if action == "iam:createpolicy" {
		return true
	}
	return sensitiveActions.HasPrivEsc(action)
}

// isElevatedAction reports whether an action grants elevated privilege
// when applied to a broad resource.
func isElevatedAction(action string) bool {
	switch action {
	case "iam:passrole", "iam:createrole",
		"ec2:*", "s3:*", "lambda:*", "kms:*",
		"ec2:purchasereservedinstancesoffering",
		"savingsplans:createsavingsplan",
		"ec2:modifyreservedinstances",
		"aws-marketplace:subscribe",
		"aws-marketplace:acceptagreementrequest",
		"aws-marketplace:acceptagreementapprovalrequest",
		"aws-marketplace:createagreementrequest":
		return true
	}
	return false
}

// isEffectivelyBroadResource reports whether resource is wildcard-
// equivalent for privilege-classification purposes.
//
// True when:
//   - resource is "*" or "arn:aws:*"
//   - non-ARN wildcard (e.g. "mybucket*") — conservative
//   - ARN with trailing "*" where the wildcard covers the resource
//     type segment or higher (e.g. "arn:aws:s3:::*",
//     "arn:aws:iam::123:*")
//
// False when:
//   - no trailing "*" (specific resource)
//   - ARN with trailing "*" deep in the resource path (e.g.
//     "arn:aws:s3:::bucket/prefix/*") — targets a sub-path
//     within one resource, not the entire type
func isEffectivelyBroadResource(resource string) bool {
	if resource == "*" || resource == "arn:aws:*" {
		return true
	}
	if !strings.HasSuffix(resource, "*") {
		return false
	}
	if !strings.HasPrefix(resource, "arn:") {
		return true
	}
	// ARN: arn:partition:service:region:account:resourcetype/path
	// Count colon-separated segments before the wildcard. A wildcard
	// in segment ≤5 covers the resource type; deeper targets a
	// specific sub-path.
	beforeWild := resource[:strings.LastIndex(resource, "*")]
	return strings.Count(beforeWild, ":") < 6
}
