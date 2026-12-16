// Command smtprove writes SMT-LIB queries for the
// s3-broad-write-scope pattern; pipe them into a solver:
//
//	go run ./examples/s3-broad-write-scope/smtprove | z3 -in
//
// Where the CEL
// example (sibling main.go) detects the unsafe configuration
// state ("the policy is in prefix mode"), this program answers
// the deeper question: *given the prefix the policy admits, is
// there a concrete object key that the policy permits AND that
// the application's intended-key pattern excludes?*
//
// CEL evaluates a state predicate. Z3 enumerates a witness over
// a search space. They answer different questions about the
// same configuration.
//
// # Modelling note
//
// This program models the search space as a finite enum of named
// keys, encoded as integer constants:
//
//	0 = "files/abc-uuid/photo.png"   (intended)
//	1 = "files/admin.html"            (admitted by prefix, NOT intended)
//	2 = "files/../etc/passwd"         (admitted, path traversal)
//
// The constraint set encodes:
//   - admitted = (key in admitted_set), the set the bucket policy
//     permits.
//   - intended = (key in intended_set), the set the application's
//     key generator produces.
//
// The unsafe predicate the solver discharges:
//
//	admitted AND NOT intended
//
// SAT → at least one concrete key the policy admits is outside
// the intended set; one query per key names which.
// UNSAT → every admitted key is intended (the remediated case
// where the policy binds an exact key).
//
// A real production model would parse the policy's Resource
// pattern as a finite-state automaton or use the solver's string
// theory. The demo here keeps the encoding legible.
package main

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"slices"

	"github.com/sufield/stave/examples/lib/smtemit"
)

// witnessLabels are the named keys the model enumerates over.
// Indices match the integer constants the solver uses.
var witnessLabels = []string{
	"files/abc-uuid/photo.png",
	"files/admin.html",
	"files/../etc/passwd",
}

const (
	idxIntended   = 0 // the only key the application actually wants
	idxFlatNoUUID = 1 // admitted by prefix; missing UUID layer
	idxTraversal  = 2 // admitted by prefix; classic path traversal
	witnessCount  = 3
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
		ok = runProof(d, filepath.Join(root, "fixtures/before/observations"), "before (prefix-mode)") && ok
	}
	if phase == "after" || phase == "both" {
		ok = runProof(d, filepath.Join(root, "fixtures/after/observations"), "after  (exact-mode)") && ok
	}
	if !ok || d.Err() != nil {
		os.Exit(1)
	}
}

// runProof loads the upload policy from the fixture and writes the
// "admitted AND NOT intended" query, then one query per key.
func runProof(d *smtemit.Doc, snapshotsDir, label string) bool {
	mode, exemplar, err := loadUploadPolicy(snapshotsDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[%s] load: %v\n", label, err)
		return false
	}

	const key = "key"
	decls := []string{smtemit.IntDecl(key)}
	admittedIndices := indicesAdmittedBy(mode)
	admitted := smtemit.OneOf(key, admittedIndices)
	// intended = key == idxIntended (the single key the
	// application's UUID-prefixed naming convention produces).
	intended := smtemit.Eq(key, smtemit.Int(idxIntended))
	unsafe := smtemit.And(admitted, smtemit.Not(intended))

	d.Echo("=== %s ===", label)
	d.Echo("  policy mode: %s   exemplar: %s", mode, exemplar)
	d.Echo("  admitted set: %v", labelsForIndices(admittedIndices))
	d.Echo("  intended set: [%q]", witnessLabels[idxIntended])
	d.Check("  verdict", "an admitted key falls outside the intended set",
		"every admitted key is intended", decls, unsafe)
	d.Witnesses(key, decls, unsafe, witnessLabels,
		"the policy admits this key and it is unintended", "it does not")
	return true
}

// indicesAdmittedBy returns the witness indices the policy admits
// under the given mode. Prefix mode admits every key whose label
// starts with "files/" (all three witnesses); exact mode admits
// only the single intended key.
func indicesAdmittedBy(mode string) []int {
	switch mode {
	case "prefix":
		return []int{idxIntended, idxFlatNoUUID, idxTraversal}
	case "exact":
		return []int{idxIntended}
	default:
		return nil
	}
}

func labelsForIndices(idxs []int) []string {
	out := make([]string, 0, len(idxs))
	for _, i := range idxs {
		out = append(out, witnessLabels[i])
	}
	return out
}

// loadUploadPolicy reads the snapshot directory and returns the
// upload policy's mode ("prefix" or "exact") plus an exemplar key
// for human-readable output (the prefix string or exact key).
//
// The reader decodes obs.v0.1 JSON directly: the schema is
// self-describing, so Stave is not the only reasoner that can
// read it.
func loadUploadPolicy(snapshotsDir string) (mode, exemplar string, err error) {
	entries, err := os.ReadDir(snapshotsDir)
	if err != nil {
		return "", "", fmt.Errorf("read dir %s: %w", snapshotsDir, err)
	}
	// Latest snapshot wins on duplicates: sort filenames
	// (timestamp-named) so the last one read is the most recent.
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
			return "", "", err
		}
		var snap struct {
			Assets []struct {
				Type       string         `json:"type"`
				Properties map[string]any `json:"properties"`
			} `json:"assets"`
		}
		if err := json.Unmarshal(raw, &snap); err != nil {
			return "", "", fmt.Errorf("parse %s: %w", name, err)
		}
		for _, a := range snap.Assets {
			if a.Type != "s3_upload_policy" {
				continue
			}
			upload, _ := a.Properties["s3_upload"].(map[string]any)
			if upload == nil {
				continue
			}
			mode, _ = upload["allowed_key_mode"].(string)
			if v, ok := upload["allowed_prefix"].(string); ok && v != "" {
				exemplar = v + "*"
			} else if v, ok := upload["allowed_key"].(string); ok && v != "" {
				exemplar = v
			}
			return mode, exemplar, nil
		}
	}
	return "", "", fmt.Errorf("no s3_upload_policy asset found in %s", snapshotsDir)
}

// exampleRoot resolves the sibling fixtures/ directory by walking
// up from this file's package directory (smtprove/) to the parent
// example directory. runtime.Caller anchors the lookup so the
// program works regardless of cwd.
func exampleRoot() (string, error) {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		return "", fmt.Errorf("runtime.Caller(0) unavailable")
	}
	return filepath.Dir(filepath.Dir(file)), nil
}
