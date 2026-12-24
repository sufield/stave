package stave_test

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"time"

	"github.com/sufield/stave/pkg/stave"
)

// Evaluate one snapshot held in memory with the built-in catalog, then
// gate on the result without writing a file: the in-process form of
// `stave apply --format json | stave ci gate --in -`.
func ExampleApplyJSON() {
	ctx := context.Background()
	// An obs.v0.1 document: here a user who can attach any policy to itself.
	snapshot, err := os.Open("../../testdata/e2e/e2e-disclosure-rhino-attachuserpolicy/observations/2018-05-01T000000Z.json")
	if err != nil {
		fmt.Println(err)
		return
	}
	defer snapshot.Close()

	out, err := stave.ApplyJSON(ctx, stave.Config{
		Snapshot: snapshot,
		EvalTime: time.Date(2018, 5, 11, 0, 0, 0, 0, time.UTC), // fixed for repeatable output
	})
	if err != nil {
		fmt.Println(err)
		return
	}
	gate, err := stave.Gate(ctx, stave.GateConfig{
		Policy:     stave.GateFailOnAnyViolation,
		Evaluation: bytes.NewReader(out),
	})
	if err != nil {
		fmt.Println(err)
		return
	}
	fmt.Println("passed:", gate.Passed)
	// Output:
	// passed: false
}
