// Command smtprove writes SMT-LIB queries for the s3-public-read-policy
// pattern; pipe them into a solver:
//
//	go run ./examples/s3-public-read-policy/smtprove | z3 -in
//
// The CEL example at
// the parent main.go detects the unsafe state ("the bucket's
// public_read fold is true"); this program reads the raw bucket
// policy from storage.policy_json and enumerates concrete
// (principal, action, resource) triples the policy admits that
// fall outside the application's intended access.
//
// # Modelling note
//
// Same int-enum encoding pattern as the other Z3 provers in
// examples/. The witnesses are named (principal, action, resource)
// triples encoded as integer constants; the Go side walks each
// Allow statement to decide which witnesses each statement
// admits, and Z3 enumerates a witness in
// (admitted ∧ dangerous ∧ ¬intended).
//
//	0 = (AppRole,  s3:GetObject, bucket/intended-input.csv)        intended
//	1 = (Principal:*, s3:GetObject, bucket/customer-data.csv)      DANGEROUS (anonymous read)
//	2 = (Principal:*, s3:GetObject, bucket/.env)                   DANGEROUS (anonymous secret read)
//	3 = (Principal:*, s3:GetObject, bucket/intended-input.csv)     DANGEROUS (anonymous read of intended object)
//
// "Dangerous" here means Principal=`*` — the request is
// unauthenticated. The intended set is the single AppRole
// access; everything else is a witness Z3 can extract.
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
	principal string
	action    string
	resource  string
	intended  bool
	dangerous bool
}

const (
	roleAppARN = "arn:aws:iam::111122223333:role/AcmeUploadsApp"
	bucket     = "arn:aws:s3:::acme-customer-uploads"
)

var witnesses = []witness{
	{principal: roleAppARN, action: "s3:GetObject", resource: bucket + "/intended-input.csv", intended: true},
	{principal: "*", action: "s3:GetObject", resource: bucket + "/customer-data.csv", dangerous: true},
	{principal: "*", action: "s3:GetObject", resource: bucket + "/.env", dangerous: true},
	{principal: "*", action: "s3:GetObject", resource: bucket + "/intended-input.csv", dangerous: true},
}

type statement struct {
	Effect    string `json:"Effect"`
	Principal any    `json:"Principal"`
	Action    any    `json:"Action"`
	Resource  any    `json:"Resource"`
}

type policyDoc struct {
	Statement []statement `json:"Statement"`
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
		ok = runProof(d, filepath.Join(root, "fixtures/before/observations"), "before (Principal:*)") && ok
	}
	if phase == "after" || phase == "both" {
		ok = runProof(d, filepath.Join(root, "fixtures/after/observations"), "after  (scoped Principal)") && ok
	}
	if !ok || d.Err() != nil {
		os.Exit(1)
	}
}

func runProof(d *smtemit.Doc, snapshotsDir, label string) bool {
	statements, err := loadPolicy(snapshotsDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[%s] load: %v\n", label, err)
		return false
	}

	admittedIndices := admittedByStatements(statements)

	const req = "request"
	decls := []string{smtemit.IntDecl(req)}
	admitted := smtemit.OneOf(req, admittedIndices)
	dangerous := smtemit.OneOf(req, dangerousIndices())
	intended := smtemit.OneOf(req, intendedIndices())
	unsafe := smtemit.And(admitted, dangerous, smtemit.Not(intended))

	d.Echo("=== %s ===", label)
	d.Echo("  policy statements: %d", len(statements))
	for i, st := range statements {
		d.Echo("    [%d] Effect=%s Principal=%v Action=%v Resource=%v",
			i, st.Effect, st.Principal, st.Action, st.Resource)
	}
	d.Echo("  admitted requests: %d / %d", len(admittedIndices), len(witnesses))
	d.Echo("  intended scope:    %v", indexLabels(intendedIndices()))
	d.Check("  verdict", "an anonymous read is admitted outside the intended scope",
		"no anonymous read is admitted outside the intended scope", decls, unsafe)
	d.Witnesses(req, decls, unsafe, indexLabels(allIndices()),
		"the policy admits this anonymous request outside the intended scope", "it does not")
	return true
}

// allIndices lists every witness index, in order.
func allIndices() []int {
	out := make([]int, len(witnesses))
	for i := range witnesses {
		out[i] = i
	}
	return out
}

// admittedByStatements walks each Allow statement and collects
// the witness indices whose principal + action + resource match.
func admittedByStatements(statements []statement) []int {
	seen := map[int]struct{}{}
	for _, st := range statements {
		if !strings.EqualFold(st.Effect, "Allow") {
			continue
		}
		actions := stringList(st.Action)
		resources := stringList(st.Resource)
		for i, w := range witnesses {
			if !principalMatches(st.Principal, w.principal) {
				continue
			}
			if !actionMatches(actions, w.action) {
				continue
			}
			if !resourceMatches(resources, w.resource) {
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

// principalMatches reports whether the statement's Principal
// admits the witness principal.
//
//   - statement Principal == "*" → admits every principal
//     (including the witness's "*" anonymous principal).
//   - statement Principal == map with "AWS" key → admits if
//     the listed ARNs include the witness's principal exactly.
//   - any other shape → no match.
//
// Witness principal "*" represents an anonymous request; only
// statements with Principal "*" admit it.
func principalMatches(stmtPrincipal any, witnessPrincipal string) bool {
	switch p := stmtPrincipal.(type) {
	case string:
		return p == "*" || p == witnessPrincipal
	case map[string]any:
		if aws, ok := p["AWS"]; ok {
			for _, arn := range stringList(aws) {
				if arn == "*" || arn == witnessPrincipal {
					return true
				}
			}
		}
		return false
	default:
		return false
	}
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

func intendedIndices() []int {
	var out []int
	for i, w := range witnesses {
		if w.intended {
			out = append(out, i)
		}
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

func indexLabels(idxs []int) []string {
	out := make([]string, 0, len(idxs))
	for _, i := range idxs {
		w := witnesses[i]
		out = append(out, fmt.Sprintf("%s %s %s", w.principal, w.action, w.resource))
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

// loadPolicy reads the snapshot directory, finds the
// aws_s3_bucket asset, and parses the embedded policy_json
// string into a list of statements. The reader is Stave-free:
// it decodes obs.v0.1 JSON directly, with no Stave import.
func loadPolicy(snapshotsDir string) ([]statement, error) {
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
					Storage struct {
						PolicyJSON string `json:"policy_json"`
					} `json:"storage"`
				} `json:"properties"`
			} `json:"assets"`
		}
		if err := json.Unmarshal(raw, &snap); err != nil {
			return nil, fmt.Errorf("parse %s: %w", name, err)
		}
		for _, a := range snap.Assets {
			if a.Type != "aws_s3_bucket" {
				continue
			}
			if a.Properties.Storage.PolicyJSON == "" {
				continue
			}
			var pol policyDoc
			if err := json.Unmarshal([]byte(a.Properties.Storage.PolicyJSON), &pol); err != nil {
				return nil, fmt.Errorf("parse policy_json: %w", err)
			}
			return pol.Statement, nil
		}
	}
	return nil, fmt.Errorf("no aws_s3_bucket with policy_json found in %s", snapshotsDir)
}

func exampleRoot() (string, error) {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		return "", fmt.Errorf("runtime.Caller(0) unavailable")
	}
	return filepath.Dir(filepath.Dir(file)), nil
}
