// Command smtprove writes the SMT-LIB queries for the
// s3-tenant-prefix-isolation pattern. The CEL example at the parent
// directory's main.go detects the unsafe configuration ("the
// app-signer doesn't enforce per-tenant prefix"); these queries ask
// a solver which cross-tenant request the signer admits but the
// application's intended access pattern excludes. Pipe the output
// into a solver:
//
//	go run ./examples/s3-tenant-prefix-isolation/smtprove | z3 -in
//
// # Modelling note
//
// The search space is encoded as a finite enum of named witness requests. Each request is a
// (requesting_tenant, target_key) pair encoded as an integer:
//
//	0 = (tenant=A, target="tenants/A/photo.png")        intended
//	1 = (tenant=A, target="tenants/B/photo.png")        cross-tenant
//	2 = (tenant=A, target="tenants/A/../B/secret.json") path traversal
//
// Constraint encoding:
//
//	admitted = key ∈ admitted_set            depends on signer flags
//	intended = (key == 0)                    each tenant only its own prefix
//	unsafe   = admitted AND NOT intended
//
// Permissive signer (enforce_prefix=false OR allow_traversal=true):
// admitted_set = {0, 1, 2}, so unsafe is SAT.
// Strict signer (enforce_prefix=true allow_traversal=false):
// admitted_set = {0}, so unsafe is UNSAT.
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

var witnessLabels = []string{
	"tenant=A → tenants/A/photo.png",
	"tenant=A → tenants/B/photo.png",
	"tenant=A → tenants/A/../B/secret.json",
}

const (
	idxOwnPrefix   = 0
	idxCrossTenant = 1
	idxTraversal   = 2
	witnessCount   = 3
)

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
		ok = runProof(d, filepath.Join(root, "fixtures/before/observations"), "before (signer permissive)") && ok
	}
	if phase == "after" || phase == "both" {
		ok = runProof(d, filepath.Join(root, "fixtures/after/observations"), "after  (signer enforced)") && ok
	}
	if !ok || d.Err() != nil {
		os.Exit(1)
	}
}

func runProof(d *smtemit.Doc, snapshotsDir, label string) bool {
	purpose, err := loadSignerPurpose(snapshotsDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[%s] load: %v\n", label, err)
		return false
	}
	enforcePrefix := !strings.Contains(purpose, "enforce_prefix=false")
	allowTraversal := strings.Contains(purpose, "allow_traversal=true")

	const key = "request"
	decls := []string{smtemit.IntDecl(key)}
	admittedIndices := indicesAdmittedBy(enforcePrefix, allowTraversal)
	admitted := smtemit.OneOf(key, admittedIndices)
	intended := smtemit.Eq(key, smtemit.Int(idxOwnPrefix))
	unsafe := smtemit.And(admitted, smtemit.Not(intended))

	d.Echo("=== %s ===", label)
	d.Echo("  signer purpose: %s", purpose)
	d.Echo("  flags: enforce_prefix=%v   allow_traversal=%v", enforcePrefix, allowTraversal)
	d.Echo("  admitted set: %v", labelsForIndices(admittedIndices))
	d.Echo("  intended set: [%q]", witnessLabels[idxOwnPrefix])
	d.Check("  verdict", "an admitted request falls outside the intended set",
		"every admitted request is intended", decls, unsafe)
	d.Witnesses(key, decls, unsafe, witnessLabels,
		"the signer admits this request and it is outside the intended set", "it does not")
	return true
}

func indicesAdmittedBy(enforcePrefix, allowTraversal bool) []int {
	switch {
	case !enforcePrefix:
		// Signer does not check the request's target prefix at
		// all — every witness is admitted.
		return []int{idxOwnPrefix, idxCrossTenant, idxTraversal}
	case allowTraversal:
		// Signer enforces the requesting tenant's prefix at
		// signing time, but does not normalize ".." — the
		// traversal request is still signed cleanly.
		return []int{idxOwnPrefix, idxTraversal}
	default:
		return []int{idxOwnPrefix}
	}
}

func labelsForIndices(idxs []int) []string {
	out := make([]string, 0, len(idxs))
	for _, i := range idxs {
		out = append(out, witnessLabels[i])
	}
	return out
}

// loadSignerPurpose reads the snapshot directory and returns
// the app_signer identity's purpose string, decoding obs.v0.1 JSON
// directly.
func loadSignerPurpose(snapshotsDir string) (string, error) {
	entries, err := os.ReadDir(snapshotsDir)
	if err != nil {
		return "", fmt.Errorf("read dir %s: %w", snapshotsDir, err)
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
			return "", err
		}
		var snap struct {
			Identities []struct {
				Type       string         `json:"type"`
				Properties map[string]any `json:"properties"`
			} `json:"identities"`
		}
		if err := json.Unmarshal(raw, &snap); err != nil {
			return "", fmt.Errorf("parse %s: %w", name, err)
		}
		for _, idn := range snap.Identities {
			if idn.Type != "app_signer" {
				continue
			}
			if p, ok := idn.Properties["purpose"].(string); ok {
				return p, nil
			}
		}
	}
	return "", fmt.Errorf("no app_signer identity found in %s", snapshotsDir)
}

func exampleRoot() (string, error) {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		return "", fmt.Errorf("runtime.Caller(0) unavailable")
	}
	return filepath.Dir(filepath.Dir(file)), nil
}
