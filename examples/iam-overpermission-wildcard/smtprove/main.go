// Command smtprove writes SMT-LIB queries for the
// iam-overpermission-wildcard pattern; pipe them into a solver:
//
//	go run ./examples/iam-overpermission-wildcard/smtprove | z3 -in
//
// The CEL example
// at the parent main.go detects the unsafe state ("the role's
// attached policy has a wildcard action on a wildcard
// resource"); this program reads the raw policy statements,
// computes the admitted (action, resource) set, and enumerates
// the specific dangerous-action witnesses the wildcard admits
// outside the role's intended scope.
//
// # Modelling note
//
// Same structural pattern as the other example provers: the
// search space is encoded as a finite enum of named (action, resource) pairs as integer
// constants:
//
//	0 = (s3:GetObject,        app-data-production/input/file.csv)   intended
//	1 = (s3:PutObject,        app-data-production/output/result.json) intended
//	2 = (s3:PutBucketPolicy,  customer-pii-bucket)                   DANGEROUS
//	3 = (s3:DeleteObject,     billing-archives/jan-2026.csv)         DANGEROUS
//	4 = (s3:PutBucketAcl,     audit-logs-bucket)                     DANGEROUS
//
// Constraint encoding:
//
//	admitted_by_policy(req)    derived from the role's statements
//	in_intended_scope(req)     req in {0, 1}
//	is_dangerous(req)          req in {2, 3, 4}
//	unsafe = admitted ∧ is_dangerous ∧ ¬in_intended_scope
//
// SAT → there exists a dangerous action the role can perform
// outside its intended scope; one query per candidate, labelled
// with its (action, resource) pair, names the witnesses.
// UNSAT → every admitted action is in the intended scope.
//
// The "admitted" predicate is computed from the policy's actual
// statements:
//   - Action "s3:*" admits every s3:* witness (broad).
//   - Specific actions admit only matching witnesses.
//   - Resource "*" admits every resource; specific ARNs admit
//     only resources whose ARN starts with the prefix.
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
	action      string
	resource    string
	resourceArn string // ARN form for prefix matching
	dangerous   bool
	intended    bool
}

var witnesses = []witness{
	{
		action:      "s3:GetObject",
		resource:    "app-data-production/input/file.csv",
		resourceArn: "arn:aws:s3:::app-data-production/input/file.csv",
		intended:    true,
	},
	{
		action:      "s3:PutObject",
		resource:    "app-data-production/output/result.json",
		resourceArn: "arn:aws:s3:::app-data-production/output/result.json",
		intended:    true,
	},
	{
		action:      "s3:PutBucketPolicy",
		resource:    "customer-pii-bucket",
		resourceArn: "arn:aws:s3:::customer-pii-bucket",
		dangerous:   true,
	},
	{
		action:      "s3:DeleteObject",
		resource:    "billing-archives/jan-2026.csv",
		resourceArn: "arn:aws:s3:::billing-archives/jan-2026.csv",
		dangerous:   true,
	},
	{
		action:      "s3:PutBucketAcl",
		resource:    "audit-logs-bucket",
		resourceArn: "arn:aws:s3:::audit-logs-bucket",
		dangerous:   true,
	},
}

type statement struct {
	Effect   string `json:"Effect"`
	Action   any    `json:"Action"`   // string OR []string
	Resource any    `json:"Resource"` // string OR []string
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
		ok = runProof(d, filepath.Join(root, "fixtures/before/observations"), "before (s3:* on *)") && ok
	}
	if phase == "after" || phase == "both" {
		ok = runProof(d, filepath.Join(root, "fixtures/after/observations"), "after  (scoped actions + ARNs)") && ok
	}
	if phase == "bybit-pattern-before" || phase == "both" {
		ok = runBybitProof(d, filepath.Join(root, "fixtures/bybit-pattern-before/observations"),
			"bybit-pattern-before (developer with s3:PutObject on company-frontend-*)") && ok
	}
	if phase == "bybit-pattern-after" || phase == "both" {
		ok = runBybitProof(d, filepath.Join(root, "fixtures/bybit-pattern-after/observations"),
			"bybit-pattern-after  (developer split: read-only on prod, full on dev)") && ok
	}
	if !ok || d.Err() != nil {
		os.Exit(1)
	}
}

func runProof(d *smtemit.Doc, snapshotsDir, label string) bool {
	statements, err := loadStatements(snapshotsDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[%s] load: %v\n", label, err)
		return false
	}

	// Compute which witness indices the policy admits, by walking
	// each statement and checking action+resource match.
	admittedIndices := admittedByStatements(statements)

	const req = "request"
	decls := []string{smtemit.IntDecl(req)}
	unsafe := smtemit.And(
		smtemit.OneOf(req, admittedIndices),
		smtemit.OneOf(req, dangerousIndices()),
		smtemit.Not(smtemit.OneOf(req, intendedIndices())))

	d.Echo("=== %s ===", label)
	d.Echo("  policy statements: %d", len(statements))
	for i, st := range statements {
		d.Echo("    [%d] Effect=%s Action=%v Resource=%v", i, st.Effect, st.Action, st.Resource)
	}
	d.Echo("  admitted requests: %d / %d", len(admittedIndices), len(witnesses))
	d.Echo("  intended scope:    %v", indexLabels(intendedIndices()))
	d.Echo("  dangerous set:     %v", indexLabels(dangerousIndices()))
	all := make([]int, len(witnesses))
	for i := range witnesses {
		all[i] = i
	}
	d.Check("  verdict", "a dangerous action is admitted outside the intended scope",
		"no dangerous action admitted outside intended scope", decls, unsafe)
	d.Witnesses(req, decls, unsafe, indexLabels(all), "admitted, dangerous and unintended", "not")
	return true
}

// admittedByStatements walks each Allow statement and collects
// the witness indices whose action + resource match.
func admittedByStatements(statements []statement) []int {
	seen := map[int]struct{}{}
	for _, st := range statements {
		if !strings.EqualFold(st.Effect, "Allow") {
			continue
		}
		actions := stringList(st.Action)
		resources := stringList(st.Resource)
		for i, w := range witnesses {
			if !actionMatches(actions, w.action) {
				continue
			}
			if !resourceMatches(resources, w.resourceArn) {
				continue
			}
			seen[i] = struct{}{}
		}
	}
	out := make([]int, 0, len(seen))
	for i := range seen {
		out = append(out, i)
	}
	slices.Sort(out)
	return out
}

// actionMatches returns true if any of the statement's actions
// covers the witness action. Handles "s3:*" / "*" wildcards.
func actionMatches(stmtActions []string, witness string) bool {
	for _, a := range stmtActions {
		if a == "*" || a == witness {
			return true
		}
		// service:* form, e.g. "s3:*" matches any "s3:Foo".
		if strings.HasSuffix(a, ":*") {
			service := strings.TrimSuffix(a, ":*")
			if strings.HasPrefix(witness, service+":") {
				return true
			}
		}
	}
	return false
}

// resourceMatches returns true if any of the statement's
// resource patterns covers the witness ARN. Handles "*" and
// trailing-"*" wildcards (e.g. "arn:aws:s3:::bucket/*").
func resourceMatches(stmtResources []string, witness string) bool {
	for _, r := range stmtResources {
		if r == "*" {
			return true
		}
		if strings.HasSuffix(r, "/*") {
			prefix := strings.TrimSuffix(r, "/*")
			if strings.HasPrefix(witness, prefix+"/") {
				return true
			}
		}
		if r == witness {
			return true
		}
	}
	return false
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

func intendedIndices() []int {
	var out []int
	for i, w := range witnesses {
		if w.intended {
			out = append(out, i)
		}
	}
	return out
}

func indexLabels(idxs []int) []string {
	out := make([]string, 0, len(idxs))
	for _, i := range idxs {
		out = append(out, witnesses[i].action+" → "+witnesses[i].resource)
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

// loadStatements reads the snapshot directory and returns the
// concatenated Allow statements from every attached_policy on
// the IAM role asset. Decodes obs.v0.1 JSON directly, with no
// Stave import.
func loadStatements(snapshotsDir string) ([]statement, error) {
	entries, err := os.ReadDir(snapshotsDir)
	if err != nil {
		return nil, fmt.Errorf("read dir %s: %w", snapshotsDir, err)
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
			return nil, err
		}
		var snap struct {
			Assets []struct {
				Type       string `json:"type"`
				Properties struct {
					Identity struct {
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
			return nil, fmt.Errorf("parse %s: %w", name, err)
		}
		for _, a := range snap.Assets {
			if a.Type != "aws_iam_role" && a.Type != "aws_iam_user" {
				continue
			}
			var out []statement
			for _, p := range a.Properties.Identity.Policies.AttachedPolicies {
				out = append(out, p.Statements...)
			}
			if len(out) > 0 {
				return out, nil
			}
		}
	}
	return nil, fmt.Errorf("no IAM role with attached_policies found in %s", snapshotsDir)
}

func exampleRoot() (string, error) {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		return "", fmt.Errorf("runtime.Caller(0) unavailable")
	}
	return filepath.Dir(filepath.Dir(file)), nil
}
