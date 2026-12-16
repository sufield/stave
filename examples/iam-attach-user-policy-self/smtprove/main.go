// Command smtprove writes SMT-LIB reachability queries
// over Rhino Security Labs' privilege-escalation technique #1
// (iam:AttachUserPolicy self-attach). The CEL example at the
// parent main.go detects the unsafe state ("the user has
// iam:AttachUserPolicy on its own ARN"); this program reads the
// raw policy statements, decides whether self-attach is
// admitted, then enumerates the specific managed policies whose
// attachment turns the user into an admin.
//
// # Modelling note
//
// Same int-enum encoding pattern as the other Z3 provers in examples/.
// The witnesses here are AWS managed policy ARNs the user could
// attach to itself if iam:AttachUserPolicy on self is admitted:
//
//	0 = arn:aws:iam::aws:policy/ReadOnlyAccess         intended (no privesc)
//	1 = arn:aws:iam::aws:policy/AdministratorAccess    DANGEROUS (full admin)
//	2 = arn:aws:iam::aws:policy/IAMFullAccess          DANGEROUS (escalate further)
//	3 = arn:aws:iam::aws:policy/PowerUserAccess        DANGEROUS (near-admin)
//
// The Go side walks each Allow statement to decide whether
// iam:AttachUserPolicy with the user's own ARN as Resource is
// admitted. If yes, every witness is admittable (the user can
// attach any managed policy to itself); if no, none are.
//
// Z3 then discharges:
//
//	admitted    = self_attach_admitted ∧ (witness ∈ all_indices)
//	dangerous   = witness ∈ {1, 2, 3}
//	intended    = witness == 0
//	unsafe      = admitted ∧ dangerous ∧ ¬intended
//
// SAT → there exists an admin-granting policy the user can
// attach. The witness is the specific ARN.
// UNSAT → either self-attach is not admitted, or only the
// non-dangerous witness (ReadOnlyAccess) would be admittable.
//
// The model intentionally treats "any managed policy" as the
// admitted set when self-attach is allowed: the full AWS
// managed-policy catalog is in the millions of bytes; a
// production analyser would parse the actual managed-policy
// docs and check which grant admin. The fixture's three named
// AWS-managed admin-granting policies are the demonstration
// surface.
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

type witness struct {
	arn       string
	dangerous bool
	intended  bool
}

var witnesses = []witness{
	{arn: "arn:aws:iam::aws:policy/ReadOnlyAccess", intended: true},
	{arn: "arn:aws:iam::aws:policy/AdministratorAccess", dangerous: true},
	{arn: "arn:aws:iam::aws:policy/IAMFullAccess", dangerous: true},
	{arn: "arn:aws:iam::aws:policy/PowerUserAccess", dangerous: true},
}

type statement struct {
	Effect   string `json:"Effect"`
	Action   any    `json:"Action"`
	Resource any    `json:"Resource"`
}

func main() {
	root, err := exampleRoot()
	if err != nil {
		log.Fatalf("locate example root: %v", err)
	}

	phase := "both"
	if len(os.Args) > 1 {
		phase = os.Args[1]
	}

	d := smtemit.New(os.Stdout)
	ok := true
	if phase == "before" || phase == "both" {
		ok = runProof(d, filepath.Join(root, "fixtures/before/observations"), "before (self-attach allowed)") && ok
	}
	if phase == "after" || phase == "both" {
		ok = runProof(d, filepath.Join(root, "fixtures/after/observations"), "after  (self-attach removed)") && ok
	}
	if !ok || d.Err() != nil {
		os.Exit(1)
	}
}

func runProof(d *smtemit.Doc, snapshotsDir, label string) bool {
	userArn, statements, err := loadUserPolicies(snapshotsDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[%s] load: %v\n", label, err)
		return false
	}

	selfAttach := selfAttachAdmitted(statements, userArn)

	const pol = "policy"
	decls := []string{smtemit.IntDecl(pol)}
	dangerous := smtemit.OneOf(pol, dangerousIndices())
	intended := smtemit.Eq(pol, smtemit.Int(0))
	admitted := smtemit.Bool(false)
	if selfAttach {
		admitted = smtemit.OneOf(pol, allWitnessIndices())
	}
	unsafe := smtemit.And(admitted, dangerous, smtemit.Not(intended))

	d.Echo("=== %s ===", label)
	d.Echo("  user: %s", userArn)
	d.Echo("  policy statements: %d", len(statements))
	for i, st := range statements {
		d.Echo("    [%d] Effect=%s Action=%v Resource=%v",
			i, st.Effect, st.Action, st.Resource)
	}
	d.Echo("  iam:AttachUserPolicy on self admitted: %v", selfAttach)
	d.Echo("  dangerous witnesses: %v", arnLabels(dangerousIndices()))
	d.Check("  verdict", "an admin-granting policy is attachable",
		"no admin-granting policy is attachable", decls, unsafe)
	d.Witnesses(pol, decls, unsafe, arnLabels(allWitnessIndices()),
		"attaching it makes the user admin", "not")
	return true
}

// selfAttachAdmitted returns true if any Allow statement grants
// iam:AttachUserPolicy with a Resource that includes the user's
// own ARN (exact match or wildcard).
func selfAttachAdmitted(statements []statement, userArn string) bool {
	for _, st := range statements {
		if !strings.EqualFold(st.Effect, "Allow") {
			continue
		}
		if !actionMatches(stringList(st.Action), "iam:AttachUserPolicy") {
			continue
		}
		if !resourceMatches(stringList(st.Resource), userArn) {
			continue
		}
		return true
	}
	return false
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
	}
	return false
}

func resourceMatches(stmtResources []string, witness string) bool {
	for _, r := range stmtResources {
		if r == "*" || r == witness {
			return true
		}
		if strings.HasSuffix(r, "/*") {
			prefix := strings.TrimSuffix(r, "/*")
			if strings.HasPrefix(witness, prefix+"/") {
				return true
			}
		}
	}
	return false
}

func allWitnessIndices() []int {
	out := make([]int, len(witnesses))
	for i := range witnesses {
		out[i] = i
	}
	return out
}

func dangerousIndices() []int {
	var out []int
	for i, w := range witnesses {
		if w.dangerous {
			out = append(out, i)
		}
	}
	return out
}

func arnLabels(idxs []int) []string {
	out := make([]string, 0, len(idxs))
	for _, i := range idxs {
		out = append(out, witnesses[i].arn)
	}
	return out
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

// loadUserPolicies returns the IAM user's ARN plus the
// concatenated Allow statements from every attached_policy on
// the user. Decodes obs.v0.1 JSON directly so the program
// runs as a separate Go module.
func loadUserPolicies(snapshotsDir string) (userArn string, statements []statement, err error) {
	entries, err := os.ReadDir(snapshotsDir)
	if err != nil {
		return "", nil, fmt.Errorf("read dir %s: %w", snapshotsDir, err)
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
			return "", nil, err
		}
		var snap struct {
			Assets []struct {
				ID         string `json:"id"`
				Type       string `json:"type"`
				Properties struct {
					Identity struct {
						Kind     string `json:"kind"`
						Policies struct {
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
			return "", nil, fmt.Errorf("parse %s: %w", name, err)
		}
		for _, a := range snap.Assets {
			if a.Type != "aws_iam_user" {
				continue
			}
			var out []statement
			for _, p := range a.Properties.Identity.Policies.AttachedPolicies {
				out = append(out, p.Statements...)
			}
			return a.ID, out, nil
		}
	}
	return "", nil, fmt.Errorf("no aws_iam_user asset found in %s", snapshotsDir)
}

func exampleRoot() (string, error) {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		return "", fmt.Errorf("runtime.Caller(0) unavailable")
	}
	return filepath.Dir(filepath.Dir(file)), nil
}
