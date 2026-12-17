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
//	go run ./examples/z3-public-exposure build/docker/demo/scenarios/01/bad | z3 -in
package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"strings"

	"github.com/sufield/stave/examples/lib/smtemit"
	"github.com/sufield/stave/pkg/stave"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: z3-public-exposure <observations-dir>")
		os.Exit(2)
	}
	obsDir := os.Args[1]

	snapshots, err := stave.LoadSnapshots(context.Background(), obsDir)
	if err != nil {
		log.Fatalf("load snapshots: %v", err)
	}
	if len(snapshots) == 0 {
		log.Fatalf("no snapshots in %s", obsDir)
	}

	// Only the latest snapshot describes the current state.
	latest := &snapshots[0]
	for i := range snapshots {
		if snapshots[i].CapturedAt.After(latest.CapturedAt) {
			latest = &snapshots[i]
		}
	}

	d := smtemit.New(os.Stdout)
	for i := range latest.Assets {
		a := &latest.Assets[i]
		if string(a.Type) != "aws_s3_bucket" {
			continue
		}
		checkBucket(d, string(a.ID), a.Properties)
	}
	if err := d.Err(); err != nil {
		log.Fatalf("write: %v", err)
	}
}

// The two snapshot fields the model reads, as the catalog's S3
// controls name them.
const (
	publicReadField   = "storage.access.public_read"
	fullyBlockedField = "storage.controls.public_access_fully_blocked"
)

// checkBucket writes one query: public read is possible when the
// bucket grants public read and Block Public Access does not block
// it. A field missing from the snapshot gets no assertion, so the
// solver may pick either value: missing data can make the bucket
// unsafe, never provably safe.
func checkBucket(d *smtemit.Doc, id string, props map[string]any) {
	decls := []string{smtemit.BoolDecl("public_read"), smtemit.BoolDecl("fully_blocked")}
	asserts := []string{smtemit.And("public_read", smtemit.Not("fully_blocked"))}
	var facts, missing []string
	for _, f := range []struct{ name, path string }{
		{"public_read", publicReadField},
		{"fully_blocked", fullyBlockedField},
	} {
		v, ok := lookupBool(props, f.path)
		if !ok {
			missing = append(missing, f.path)
			continue
		}
		facts = append(facts, fmt.Sprintf("%s=%v", f.name, v))
		asserts = append(asserts, smtemit.Eq(f.name, smtemit.Bool(v)))
	}

	sat := "UNSAFE, public read is provably possible"
	if len(missing) > 0 {
		sat = "UNSAFE or unknown, public read is possible because the snapshot lacks " +
			strings.Join(missing, " and ")
	}
	d.Check(fmt.Sprintf("%s (%s)", id, strings.Join(facts, ", ")), sat,
		"SAFE, public read is provably impossible under this model", decls, asserts...)
}

// lookupBool follows a dotted path through nested maps and reports
// whether a boolean is there.
func lookupBool(props map[string]any, path string) (bool, bool) {
	var cur any = props
	for _, k := range strings.Split(path, ".") {
		m, ok := cur.(map[string]any)
		if !ok {
			return false, false
		}
		cur = m[k]
	}
	b, ok := cur.(bool)
	return b, ok
}
