package main

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
)

var errDisagree = errors.New("the engines disagree")

type key struct{ principal, control string }

// pass is what all three engines agree on, for one reading of the undecided
// conditions.
type pass struct {
	findings []string         // "<principal ARN> <control>"
	can      map[key][]string // the targets that work, best witness first
	paths    map[string][]Hop // principal -> the shortest way to an admin
	// Questions a solver could not answer. It is not a disagreement.
	undecided map[key]string
}

type decision struct{ possible, certain *pass }

func decide(snap *Snapshot) (*decision, error) {
	possible, err := runPass(snap, false)
	if err != nil {
		return nil, fmt.Errorf("possible: %w", err)
	}
	certain, err := runPass(snap, true)
	if err != nil {
		return nil, fmt.Errorf("certain: %w", err)
	}
	return &decision{possible, certain}, nil
}

func runPass(snap *Snapshot, certain bool) (*pass, error) {
	dir, err := os.MkdirTemp("", "reason-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	tables, err := souffle(dir, snap, certain)
	if err != nil {
		return nil, err
	}
	r := &pass{can: map[key][]string{}, undecided: map[key]string{}}
	for _, row := range tables["finding"] {
		r.findings = append(r.findings, row[0]+" "+row[1])
	}
	slices.Sort(r.findings)
	for _, row := range tables["can"] {
		k := key{row[0], row[1]}
		r.can[k] = append(r.can[k], row[2])
	}
	for _, targets := range r.can {
		slices.SortFunc(targets, func(a, b string) int {
			if isMadeUp(a) != isMadeUp(b) {
				if isMadeUp(a) {
					return 1
				}
				return -1
			}
			return strings.Compare(a, b)
		})
	}
	if r.paths, err = r.adminPaths(snap, tables["edge"], tables["toadmin"]); err != nil {
		return nil, err
	}
	return r, r.checkSolvers(dir, snap, certain)
}

// adminPaths walks Soufflé's edges to the nearest admin, and must reach one for
// exactly the principals in Soufflé's toadmin.
func (r *pass) adminPaths(snap *Snapshot, edges, toAdmin [][]string) (map[string][]Hop, error) {
	next := map[string][]string{}
	for _, e := range edges {
		next[e[0]] = append(next[e[0]], e[1])
	}
	admin, want := map[string]bool{}, map[string]bool{}
	for _, p := range snap.Principals {
		slices.Sort(next[p.ARN]) // so the first path found is also the first by text
		admin[p.ARN] = p.isAdmin()
	}
	for _, row := range toAdmin {
		want[row[0]] = true
	}
	paths := map[string][]Hop{}
	for _, p := range snap.Principals {
		if admin[p.ARN] {
			continue
		}
		path := shortestPath(p.ARN, next, admin)
		for i := 1; i < len(path); i++ {
			paths[p.ARN] = append(paths[p.ARN], Hop{path[i-1], r.controlFor(path[i-1], path[i]), path[i]})
		}
		if want[p.ARN] != (paths[p.ARN] != nil) {
			return nil, fmt.Errorf("%w: %s reaches an admin: souffle %v, path %v", errDisagree, p.ARN, want[p.ARN], paths[p.ARN])
		}
	}
	return paths, nil
}

// Hop is one step of a path: from can use the control on to.
type Hop struct {
	From    string `json:"from"`
	Control string `json:"control"`
	To      string `json:"to"`
}

// controlFor names the first control, by text, that gives the edge.
func (r *pass) controlFor(from, to string) string {
	first := ""
	for k, targets := range r.can {
		if k.principal == from && slices.Contains(targets, to) && (first == "" || k.control < first) {
			first = k.control
		}
	}
	return first
}

func shortestPath(from string, next map[string][]string, admin map[string]bool) []string {
	seen, queue := map[string]bool{from: true}, [][]string{{from}}
	for len(queue) > 0 {
		path := queue[0]
		queue = queue[1:]
		last := path[len(path)-1]
		if admin[last] {
			return path
		}
		for _, n := range next[last] {
			if !seen[n] {
				seen[n] = true
				queue = append(queue, append(slices.Clone(path), n))
			}
		}
	}
	return nil
}

// checkSolvers asks Z3 and cvc5 every question that Soufflé answered. Any
// difference is an error; there is no vote.
func (r *pass) checkSolvers(dir string, snap *Snapshot, certain bool) error {
	e := newSMT(snap, certain)
	qs := e.questions()
	answers := make([][]string, len(solvers))
	for i, s := range solvers {
		var err error
		if answers[i], err = solve(s, dir, e.checkScript(qs), len(qs)); err != nil {
			return err
		}
		for _, a := range answers[i] {
			if a != "sat" && a != "unsat" && a != "unknown" {
				return fmt.Errorf("%s: %s", s.name, a)
			}
		}
	}
	var differences, witnesses []string
	var open []smtQuestion
	for i, q := range qs {
		k := key{q.principal, q.control}
		targets := r.can[k]
		want, against := "unsat", "sat"
		if len(targets) > 0 {
			want, against = against, want
		}
		all := fmt.Sprintf("%s %s: souffle %s, %s %s, %s %s", q.principal, q.control,
			want, solvers[0].name, answers[0][i], solvers[1].name, answers[1][i])
		switch z3, cvc5 := answers[0][i], answers[1][i]; {
		case z3 == against || cvc5 == against:
			differences = append(differences, all)
		case z3 == "unknown" || cvc5 == "unknown":
			r.undecided[k] = all
		case len(targets) > 0:
			open, witnesses = append(open, q), append(witnesses, targets[0])
		}
	}
	if len(differences) == 0 && len(open) > 0 {
		for _, s := range solvers {
			lines, err := solve(s, dir, e.witnessScript(open, witnesses), 3*len(open))
			if err != nil {
				return err
			}
			for i, q := range open {
				k := key{q.principal, q.control}
				again, model, accepts := lines[3*i], lines[3*i+1], lines[3*i+2]
				if again == "unknown" || accepts == "unknown" {
					r.undecided[k] = fmt.Sprintf("%s %s: %s does not know if %s is a target", q.principal, q.control, s.name, witnesses[i])
					continue
				}
				known := slices.ContainsFunc(r.can[k], func(t string) bool {
					return model == "((t "+smtString(t)+"))"
				})
				if !known || accepts != "sat" {
					differences = append(differences, fmt.Sprintf("%s %s: %s gives the target %s, and answers %s for souffle's %s",
						q.principal, q.control, s.name, model, accepts, witnesses[i]))
				}
			}
		}
	}
	if len(differences) > 0 {
		return fmt.Errorf("%w:\n%s", errDisagree, strings.Join(differences, "\n"))
	}
	return nil
}

// Verdict is one line of output.
type Verdict struct {
	Principal string `json:"principal"`
	Control   string `json:"control"`
	Verdict   string `json:"verdict"`
	Witness   string `json:"witness,omitempty"`
	Latent    bool   `json:"latent,omitempty"` // only a made-up target works
	// The statement that allows each action on the witness.
	Grants []Grant `json:"grants,omitempty"`
	// Only for SAT_IF: what must hold.
	DependsOn []string `json:"depends_on,omitempty"`
	// The snapshot does not say if this resource exists. Only for INCONCLUSIVE.
	Resource    string `json:"resource,omitempty"`
	PathToAdmin []Hop  `json:"path_to_admin,omitempty"`
}

// Grant is the first Allow statement that matches an action.
type Grant struct {
	Action    string `json:"action"`
	Policy    string `json:"policy"`
	Statement int    `json:"statement"` // from 0
}

func newGrant(action, id string) Grant {
	at := strings.LastIndex(id, "#")
	index, _ := strconv.Atoi(id[at+1:]) // the parser wrote it
	return Grant{action, id[:at], index}
}

// evidence says how p can use the question on a target, for people to read. It
// decides nothing: the engines did. missing is the first action that is not
// allowed, or "" if all are.
type evidence struct {
	grants     []Grant
	conditions []string
	missing    string
}

func (s *Snapshot) evidence(p Principal, q Question, target string, certain bool) evidence {
	var e evidence
	if q.Target == "assume_role" {
		return s.assumeEvidence(p, target, certain)
	}
	if q.Target == "service_role" && !isMadeUp(target) {
		_, e.conditions = s.principal(target).trustEvidence(certain, func(t Trust) bool { return t.namesService(q.Service) != "" })
	}
	for _, a := range q.Actions {
		resource := target
		if !onTarget(a) {
			resource = s.probe(a)
		}
		if !e.allow(p, a, resource, certain) {
			e.missing = a
			break
		}
	}
	return e
}

func (s *Snapshot) assumeEvidence(p Principal, target string, certain bool) (e evidence) {
	role := s.principal(target)
	e.missing = assumeRole
	for _, how := range []string{"named", "root"} {
		if !slices.Contains(role.trustedAs(p, s.Account, certain), how) {
			continue
		}
		var try evidence
		first, conditions := role.trustEvidence(certain, func(t Trust) bool { return t.names(p, s.Account) == how || !t.Allow && t.names(p, s.Account) != "" })
		try.conditions = conditions
		try.grants = []Grant{newGrant(assumeRole, first)}
		if how == "root" {
			if try.allow(p, assumeRole, target, certain) {
				return try
			}
			continue
		}
		_, conditions, denied := matching(p.Identity, assumeRole, target, certain)
		try.conditions = append(try.conditions, conditions...)
		if p.Kind == "role" && p.Bounded {
			allow, more, no := matching(p.Boundary, assumeRole, target, certain)
			try.conditions = append(append(try.conditions, allow.Undecided...), more...)
			denied = denied || no || allow.ID == ""
		}
		if !denied {
			return try
		}
	}
	return e
}

// allow adds the grant and the conditions of one action, if it is allowed.
func (e *evidence) allow(p Principal, action, resource string, certain bool) bool {
	first, conditions, denied := matching(p.Identity, action, resource, certain)
	if denied || first.ID == "" {
		return false
	}
	e.conditions = append(append(e.conditions, first.Undecided...), conditions...)
	if p.Bounded {
		allow, conditions, denied := matching(p.Boundary, action, resource, certain)
		if denied || allow.ID == "" {
			return false
		}
		e.conditions = append(append(e.conditions, allow.Undecided...), conditions...)
	}
	e.grants = append(e.grants, newGrant(action, first.ID))
	return true
}

// matching finds the first Allow that counts in this pass, one without
// conditions if there is one, and what must not hold for a Deny.
func matching(statements []Statement, action, resource string, certain bool) (first Statement, conditions []string, denied bool) {
	for _, s := range statements {
		onResource := slices.ContainsFunc(s.Resources, func(p string) bool { return globMatch(p, resource) }) != s.NotResource
		undecided := len(s.Undecided) > 0
		switch {
		case !onResource || !s.coversAction(action) || undecided && s.Allow && certain:
		case !s.Allow && undecided && !certain:
			conditions = append(conditions, notAll(s.Undecided))
		case !s.Allow:
			denied = true
		case first.ID == "" || len(first.Undecided) > 0 && !undecided:
			first = s
		}
	}
	return first, conditions, denied
}

// trustEvidence is the same for a trust policy that is known to match.
func (r Principal) trustEvidence(certain bool, match func(Trust) bool) (first string, conditions []string) {
	var allow Trust
	for _, t := range r.Trust {
		undecided := len(t.Undecided) > 0
		switch {
		case !match(t) || undecided && certain:
		case !t.Allow:
			conditions = append(conditions, notAll(t.Undecided))
		case allow.ID == "" || len(allow.Undecided) > 0 && !undecided:
			allow = t
		}
	}
	return allow.ID, append(conditions, allow.Undecided...)
}

func notAll(conditions []string) string { return "not (" + strings.Join(conditions, " and ") + ")" }

func (s *Snapshot) principal(arn string) Principal {
	i := slices.IndexFunc(s.Principals, func(p Principal) bool { return p.ARN == arn })
	if i < 0 {
		return Principal{}
	}
	return s.Principals[i]
}

// explain finds the way that works on the witness.
func (s *Snapshot) explain(p Principal, control, witness string, certain bool) (evidence, error) {
	for _, q := range questions {
		if q.Control != control || q.Target != "assume_role" && !slices.Contains(s.targets(p, q, certain), witness) {
			continue
		}
		if e := s.evidence(p, q, witness, certain); e.missing == "" {
			slices.Sort(e.conditions)
			e.conditions = slices.Compact(e.conditions)
			return e, nil
		}
	}
	return evidence{}, fmt.Errorf("no statements explain why %s has %s on %s", p.ARN, control, witness)
}

// narrowOnly: p has every action of the question, but at least one only on
// other resources than the probe. It names the first of those.
func narrowOnly(snap *Snapshot, p Principal, q Question) string {
	if q.Target != "service_resource" {
		return ""
	}
	narrow := ""
	for _, a := range q.Actions {
		resource := resourceOf(p.Identity, a, snap.probe(a))
		if resource == "" || p.Bounded && resourceOf(p.Boundary, a, snap.probe(a)) == "" {
			return ""
		}
		if p.Bounded && globMatch(resource, snap.probe(a)) {
			resource = resourceOf(p.Boundary, a, snap.probe(a))
		}
		if narrow == "" && !globMatch(resource, snap.probe(a)) {
			narrow = resource
		}
	}
	return narrow
}

// resourceOf finds a resource pattern that the action is allowed on, the probe's
// if there is one; "" if there is none or a Deny covers every resource.
func resourceOf(statements []Statement, action, probe string) string {
	found := ""
	for _, s := range statements {
		if !s.coversAction(action) {
			continue
		}
		if !s.Allow {
			if len(s.Undecided) == 0 && !s.NotResource && slices.Contains(s.Resources, "*") {
				return ""
			}
			continue
		}
		patterns := s.Resources
		if s.NotResource {
			patterns = []string{"*"}
		}
		for _, r := range patterns {
			if found == "" || globMatch(r, probe) && !globMatch(found, probe) {
				found = r
			}
		}
	}
	return found
}

func (d *decision) verdicts(snap *Snapshot) ([]Verdict, error) {
	var out []Verdict
	for _, p := range snap.Principals {
		seen := map[string]bool{}
		for _, q := range questions {
			if seen[q.Control] {
				continue
			}
			seen[q.Control] = true
			k := key{p.ARN, q.Control}
			v := Verdict{Principal: p.ARN, Control: q.Control, Verdict: "UNSAT"}
			targets, path := d.certain.can[k], d.certain.paths[p.ARN]
			switch {
			case p.isAdmin():
				v.Verdict, targets = "ALREADY_ADMIN", nil
			case d.possible.undecided[k] != "" || d.certain.undecided[k] != "":
				v.Verdict, targets = "UNDECIDED", nil
			case len(targets) > 0:
				v.Verdict = "SAT"
			case len(d.possible.can[k]) > 0:
				v.Verdict, targets, path = "SAT_IF", d.possible.can[k], d.possible.paths[p.ARN]
			default:
				if v.Resource = narrowOnly(snap, p, q); v.Resource != "" {
					v.Verdict = "INCONCLUSIVE"
				}
			}
			if len(targets) > 0 {
				v.Witness, v.Latent, v.PathToAdmin = targets[0], isMadeUp(targets[0]), path
				e, err := snap.explain(p, q.Control, v.Witness, v.Verdict == "SAT")
				if err != nil {
					return nil, err
				}
				v.Grants, v.DependsOn = e.grants, e.conditions
			}
			out = append(out, v)
		}
	}
	return out, nil
}
