// Command z3-public-exposure demonstrates how a Go program can
// use Stave's library API to load an observation snapshot, then
// write a small property as SMT-LIB for a solver to verify.
//
// The example is intentionally tiny — it reasons over two
// boolean facts per S3 bucket and asks "is there any way for
// public access to be possible?" The point is the SHAPE of the
// pipeline, not feature parity with Stave's own evaluator:
//
//	observations dir
//	  -> Stave loader (library API)
//	  -> []asset.Snapshot
//	  -> per-bucket SMT-LIB query
//	  -> solver sat/unsat verdict
//
// The program never starts a solver. Pipe its output into one:
//
//	go run ./examples/z3-public-exposure examples/public-bucket/observations | z3 -in
package main

import (
	"context"
	"fmt"
	"log"
	"os"

	"github.com/sufield/stave/examples/lib/smtemit"
	"github.com/sufield/stave/pkg/stave"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: z3-public-exposure <observations-dir>")
		os.Exit(2)
	}
	obsDir := os.Args[1]

	// Use the Stave library API to load and parse the snapshot
	// directory. It handles file walking, JSON validation, and
	// error reporting consistently with the rest of Stave.
	snapshots, err := stave.LoadSnapshots(context.Background(), obsDir)
	if err != nil {
		log.Fatalf("load snapshots: %v", err)
	}

	// Each bucket is its own (push 1) ... (pop 1) query, so
	// assertions don't leak between checks.
	d := smtemit.New(os.Stdout)
	for _, snap := range snapshots {
		for i := range snap.Assets {
			a := &snap.Assets[i]
			if string(a.Type) != "aws_s3_bucket" {
				continue
			}
			checkBucket(d, string(a.ID), a.Properties)
		}
	}
	if err := d.Err(); err != nil {
		log.Fatalf("write: %v", err)
	}
}

// checkBucket writes a tiny S3 public-exposure model and asks
// the solver whether the unsafe predicate is satisfiable for the
// given bucket. The model has two boolean facts read from
// asset.Properties:
//
//	policy_allows_public_read     — bucket policy admits Principal:*
//	public_access_block_enabled   — PAB blocks public access
//
// Unsafe predicate: policy_allows_public_read AND NOT pab.
// sat   → public read is reachable: UNSAFE.
// unsat → not reachable in this model: SAFE.
//
// A real query would parse the full bucket-policy JSON and
// encode condition operators; this example abstracts that work
// into two booleans so the mechanics stay legible.
func checkBucket(d *smtemit.Doc, id string, props map[string]any) {
	policyPublic, _ := props["policy_allows_public_read"].(bool)
	pabBlocks, _ := props["public_access_block_enabled"].(bool)

	decls := []string{smtemit.BoolDecl("policy_public"), smtemit.BoolDecl("pab")}
	d.Check(fmt.Sprintf("%s (policy_public=%v, pab=%v)", id, policyPublic, pabBlocks),
		"UNSAFE, public read is provably possible",
		"SAFE, public read is provably impossible under this model", decls,
		smtemit.Eq("policy_public", smtemit.Bool(policyPublic)),
		smtemit.Eq("pab", smtemit.Bool(pabBlocks)),
		smtemit.And("policy_public", smtemit.Not("pab")))
}
