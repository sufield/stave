// Command smtprove writes three SMT-LIB queries against a
// DataScientist + EMR + DenyPrivEscs IAM configuration
// (the writeup-config) and a remediated version (the deny
// expanded to cover all 9 known compute-launch vectors). Pipe
// the output into a solver:
//
//	go run ./examples/iam-autoscaling-privesc-bypass/smtprove | z3 -in
//
// # Three queries
//
// Finding 1 — *Deny coverage gap.* For each of 9 known
// compute-launch vectors, are all the vector's required
// actions effectively permitted (in Allow, not in Deny)?
// The query returns SAT when at least one vector is
// reachable.
//
// Finding 2 — *PassRole reaches an admin role.* The EMR
// policy grants iam:PassRole conditioned on
// `iam:PassedToService` (a service list) but NOT scoped
// to specific role ARNs. Any role that trusts a service
// in that list is passable. demo-EC2Admin trusts
// ec2.amazonaws.com and has AdministratorAccess. The solver
// finds a witness role.
//
// Finding 3 — *Compound privesc path.* The conjunction of
// Finding 1 (a launch vector available) and Finding 2 (an
// admin-equivalent role passable) and the role's trust
// relationship matching the vector's PassedToService.
//
// # The residual
//
// On the remediated config:
//
//	Finding 1: UNSAT — all 9 vectors blocked.
//	Finding 2: SAT   — PassRole still scoped only by service.
//	Finding 3: UNSAT — no compound path open today.
//
// Finding 2's residual SAT is the article's central
// teaching beat. The remediated config closes today's
// known vectors but does not address the underlying
// architectural issue: PassRole granted by service is
// vulnerable to every new compute service AWS introduces
// until the deny list is expanded again. Scoping
// PassRole by *role ARN* — not by service — is the
// architecturally sound fix.
package main

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/sufield/stave/examples/lib/smtemit"
)

const (
	dataScientistARN = "arn:aws:iam::111122223333:user/demo-DataScientist"
	adminRoleARN     = "arn:aws:iam::111122223333:role/demo-EC2Admin"
)

type statement struct {
	Effect    string         `json:"Effect"`
	Action    any            `json:"Action"`
	Resource  any            `json:"Resource"`
	Condition map[string]any `json:"Condition,omitempty"`
}

type apiState struct {
	allow         []statement
	deny          []statement
	passRoleStmts []statement
	adminRole     adminRoleInfo
}

type adminRoleInfo struct {
	arn             string
	trustedServices []string
	hasAdmin        bool
}

func main() {
	root, err := exampleRoot()
	if err != nil {
		log.Fatalf("locate example root: %v", err)
	}

	configs := []struct {
		key   string
		label string
		dir   string
	}{
		{"writeup", "writeup-config (DataScientist + EMR + DenyPrivEscs)",
			filepath.Join(root, "fixtures/writeup-config/observations")},
		{"remediated", "remediated-config (deny expanded to all 9 known vectors)",
			filepath.Join(root, "fixtures/remediated-config/observations")},
	}

	d := smtemit.New(os.Stdout)
	for i, c := range configs {
		if i > 0 {
			d.Echo("")
		}
		d.Echo("========== %s ==========", c.label)
		state, err := loadState(c.dir)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[%s] load: %v\n", c.key, err)
			os.Exit(1)
		}
		finding1DenyCoverage(d, state)
		d.Echo("")
		finding2PassRoleReachesAdmin(d, state)
		d.Echo("")
		finding3CompoundPath(d, state)
		d.Echo("")
		printDenyCoverage(d, state)
	}

	if d.Err() != nil {
		os.Exit(1)
	}
}

// finding1DenyCoverage walks every compute-launch vector
// in the registry and asks: "is there a vector whose
// required actions are all in Allow and none in Deny?"
// The solver searches over the vector index.
func finding1DenyCoverage(d *smtemit.Doc, state apiState) {
	var available []int
	for i, v := range computeLaunchVectors {
		if vectorEffectivelyAvailable(v, state) {
			available = append(available, i)
		}
	}

	const req = "vector_idx"
	decls := []string{smtemit.IntDecl(req)}
	availZ := smtemit.OneOf(req, available)

	d.Echo("--- Finding 1: deny coverage gap ---")
	d.Echo("  query:    among %d known compute-launch vectors, is any one", len(computeLaunchVectors))
	d.Echo("            effectively permitted (Allow ∧ ¬Deny)?")
	d.Echo("  vectors available: %d / %d", len(available), len(computeLaunchVectors))
	d.Check("  verdict", "a launch vector is open (the deny does not cover its actions)",
		"every known compute-launch vector is denied", decls, availZ)
	d.Witnesses(req, decls, availZ, vectorLabels(), "effectively permitted", "denied")
}

// vectorLabels names each compute-launch vector, in index order.
func vectorLabels() []string {
	out := make([]string, len(computeLaunchVectors))
	for i, v := range computeLaunchVectors {
		out[i] = fmt.Sprintf("%s — %s %v", v.Service, v.Description, v.RequiredActions)
	}
	return out
}

// finding2PassRoleReachesAdmin asks: "does the principal's
// PassRole grant reach an admin-equivalent role?"
//
// Witness set: candidate target roles. For each, check
// whether the PassRole condition admits the role's trust
// relationship AND the role has admin permissions. This
// finding is sat in BOTH writeup and remediated: the deny
// expansion does not address the PassRole scoping issue.
func finding2PassRoleReachesAdmin(d *smtemit.Doc, state apiState) {
	// Single witness — the demo-EC2Admin role from the
	// fixture. A production analyser would enumerate every
	// role in the account; the demo's single witness is
	// sufficient to show the structural issue.
	var reachable []int
	if state.adminRole.hasAdmin && passRoleAdmitsTrust(state.passRoleStmts, state.deny, state.adminRole.trustedServices) {
		reachable = append(reachable, 0)
	}

	const req = "role_idx"
	decls := []string{smtemit.IntDecl(req)}
	reachableZ := smtemit.OneOf(req, reachable)

	d.Echo("--- Finding 2: PassRole reaches an admin-equivalent role ---")
	d.Echo("  query:    is there an admin role whose trust matches the principal's")
	d.Echo("            PassRole `iam:PassedToService` condition?")
	d.Echo("  reachable admin roles: %d / %d", len(reachable), 1)
	d.Echo("  candidate: %s (trusts %v)", state.adminRole.arn, state.adminRole.trustedServices)
	d.Check("  verdict", "the admin role is passable: the PassRole condition admits any role trusting one of those services, so any new compute service AWS adds becomes an exploit path until the deny list is expanded",
		"no admin role is reachable via PassRole", decls, reachableZ)
}

// finding3CompoundPath asks: "does there exist a complete
// privesc chain — a launch vector that is available AND
// passes a role trusted by that vector's service AND that
// role is admin?" This is the conjunction of Findings 1
// and 2 with the trust-relationship gate.
func finding3CompoundPath(d *smtemit.Doc, state apiState) {
	// The vectors that satisfy all three conditions: vector
	// available, role trusts the vector's service, role is
	// admin and PassRole-reachable.
	var available []int
	for i, v := range computeLaunchVectors {
		if !vectorEffectivelyAvailable(v, state) {
			continue
		}
		if !state.adminRole.hasAdmin {
			continue
		}
		if !slices.Contains(state.adminRole.trustedServices, v.PassedToService) {
			continue
		}
		if !passRoleAdmitsTrust(state.passRoleStmts, state.deny, []string{v.PassedToService}) {
			continue
		}
		available = append(available, i)
	}

	const req = "compound_idx"
	decls := []string{smtemit.IntDecl(req)}
	availZ := smtemit.OneOf(req, available)

	d.Echo("--- Finding 3: complete privesc chain ---")
	d.Echo("  query:    is there an available compute-launch vector + an admin")
	d.Echo("            role + a trust relationship that all line up?")
	d.Echo("  compound paths: %d", len(available))
	d.Check("  verdict", "a vector passes "+state.adminRole.arn+", which has AdministratorAccess; the principal reads its IMDS credentials and becomes admin",
		"no compound privesc path open", decls, availZ)
	d.Witnesses(req, decls, availZ, vectorLabels(), "completes the chain", "not")
}

// printDenyCoverage prints the per-vector verdict matrix
// so the article can quote it directly.
func printDenyCoverage(d *smtemit.Doc, state apiState) {
	d.Echo("--- Deny coverage analysis ---")
	for _, v := range computeLaunchVectors {
		denied := actionsAllDenied(v.RequiredActions, state.deny)
		status := "BLOCKED   "
		if !denied {
			status = "NOT BLOCKED"
		}
		d.Echo("  %-15s %s : %s", v.Service, status, v.Description)
	}
}

// vectorEffectivelyAvailable returns true if every
// required action of the vector is in some Allow statement
// and not in any Deny statement, AND the principal has a
// PassRole grant for the vector's PassedToService.
func vectorEffectivelyAvailable(v computeLaunchVector, state apiState) bool {
	for _, action := range v.RequiredActions {
		if !actionEffectivelyAllowed(action, state) {
			return false
		}
	}
	if !passRoleAdmitsTrust(state.passRoleStmts, state.deny, []string{v.PassedToService}) {
		return false
	}
	return true
}

// actionEffectivelyAllowed returns true if the action is
// permitted by some Allow statement and not blocked by
// any Deny statement.
func actionEffectivelyAllowed(action string, state apiState) bool {
	allowed := false
	for _, st := range state.allow {
		if !strings.EqualFold(st.Effect, "Allow") {
			continue
		}
		if actionMatches(stringList(st.Action), action) {
			allowed = true
			break
		}
	}
	if !allowed {
		return false
	}
	for _, st := range state.deny {
		if !strings.EqualFold(st.Effect, "Deny") {
			continue
		}
		if actionMatches(stringList(st.Action), action) {
			return false
		}
	}
	return true
}

// actionsAllDenied returns true if every action is
// covered by some Deny statement.
func actionsAllDenied(actions []string, deny []statement) bool {
	for _, action := range actions {
		denied := false
		for _, st := range deny {
			if actionMatches(stringList(st.Action), action) {
				denied = true
				break
			}
		}
		if !denied {
			return false
		}
	}
	return true
}

// passRoleAdmitsTrust returns true if some PassRole Allow
// statement admits a role whose trust relationship
// includes one of the candidate services.
func passRoleAdmitsTrust(passStmts []statement, deny []statement, candidateServices []string) bool {
	// First, ensure iam:PassRole is not denied.
	for _, st := range deny {
		if actionMatches(stringList(st.Action), "iam:PassRole") {
			return false
		}
	}
	for _, st := range passStmts {
		if !actionMatches(stringList(st.Action), "iam:PassRole") {
			continue
		}
		// Check the iam:PassedToService condition (if any).
		condServices := extractPassedToServices(st.Condition)
		if len(condServices) == 0 {
			// Unconditional PassRole admits any service.
			return true
		}
		for _, candidate := range candidateServices {
			for _, cond := range condServices {
				if cond == candidate {
					return true
				}
			}
		}
	}
	return false
}

// extractPassedToServices reads the iam:PassedToService
// service list from a Condition block, if present.
func extractPassedToServices(condition map[string]any) []string {
	if condition == nil {
		return nil
	}
	stringEq, _ := condition["StringEquals"].(map[string]any)
	if stringEq == nil {
		return nil
	}
	v, ok := stringEq["iam:PassedToService"]
	if !ok {
		return nil
	}
	return stringList(v)
}

func actionMatches(stmtActions []string, witness string) bool {
	for _, a := range stmtActions {
		if a == "*" || a == witness {
			return true
		}
		if strings.HasSuffix(a, ":*") {
			service := strings.TrimSuffix(a, ":*")
			if strings.HasPrefix(witness, service+":") {
				return true
			}
		}
		if star := strings.Index(a, "*"); star > 0 {
			prefix := a[:star]
			if strings.HasPrefix(witness, prefix) {
				return true
			}
		}
	}
	return false
}

func stringList(v any) []string {
	switch t := v.(type) {
	case string:
		return []string{t}
	case []any:
		out := make([]string, 0, len(t))
		for _, e := range t {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}

// loadState reads the snapshot dir, finds the principal
// (aws_iam_user) and the admin role (aws_iam_role),
// extracts and partitions the principal's policy
// statements into allow / deny / passRole sets.
func loadState(snapshotsDir string) (apiState, error) {
	var state apiState
	entries, err := os.ReadDir(snapshotsDir)
	if err != nil {
		return state, err
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() || filepath.Ext(e.Name()) != ".json" {
			continue
		}
		names = append(names, e.Name())
	}
	slices.Sort(names)

	for _, name := range names {
		raw, err := os.ReadFile(filepath.Join(snapshotsDir, name))
		if err != nil {
			return state, err
		}
		var snap struct {
			Assets []struct {
				ID         string `json:"id"`
				Type       string `json:"type"`
				Properties struct {
					Identity struct {
						Kind            string   `json:"kind"`
						TrustedServices []string `json:"trusted_services"`
						Policies        struct {
							AttachedPolicies []struct {
								Name       string      `json:"name"`
								Statements []statement `json:"statements"`
							} `json:"attached_policies"`
						} `json:"policies"`
					} `json:"identity"`
				} `json:"properties"`
			} `json:"assets"`
		}
		if err := json.Unmarshal(raw, &snap); err != nil {
			return state, err
		}

		for _, a := range snap.Assets {
			if a.Type == "aws_iam_user" && a.ID == dataScientistARN {
				for _, p := range a.Properties.Identity.Policies.AttachedPolicies {
					for _, st := range p.Statements {
						switch strings.ToUpper(st.Effect) {
						case "ALLOW":
							if actionMatches(stringList(st.Action), "iam:PassRole") {
								state.passRoleStmts = append(state.passRoleStmts, st)
							}
							state.allow = append(state.allow, st)
						case "DENY":
							state.deny = append(state.deny, st)
						}
					}
				}
			}
			if a.Type == "aws_iam_role" && a.ID == adminRoleARN {
				state.adminRole.arn = a.ID
				state.adminRole.trustedServices = a.Properties.Identity.TrustedServices
				for _, p := range a.Properties.Identity.Policies.AttachedPolicies {
					for _, st := range p.Statements {
						actions := stringList(st.Action)
						resources := stringList(st.Resource)
						if strings.EqualFold(st.Effect, "Allow") {
							for _, ac := range actions {
								for _, rc := range resources {
									if ac == "*" && rc == "*" {
										state.adminRole.hasAdmin = true
									}
								}
							}
						}
					}
				}
			}
		}
	}
	return state, nil
}

func exampleRoot() (string, error) {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		return "", fmt.Errorf("runtime.Caller(0) unavailable")
	}
	return filepath.Dir(filepath.Dir(file)), nil
}
