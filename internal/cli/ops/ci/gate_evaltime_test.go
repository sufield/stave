package ci

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// --eval-time used to be validated and then ignored, so the verdict was
// stamped (and the overdue policy measured) with the wall clock.
func TestRunGateResult_AppliesEvalTime(t *testing.T) {
	ctx := context.Background()
	// The gate validates the evaluation against the out.v0.1 schema,
	// so use a real `stave apply` output rather than a hand-written stub.
	in := filepath.Join("..", "..", "..", "..", "testdata", "e2e", "e2e-s3-golden-path", "expected.out.json")
	if _, err := os.Stat(in); err != nil {
		t.Fatalf("fixture missing: %v", err)
	}
	_, _, res, err := RunGateResult(ctx, GateRunConfig{
		Policy:    "fail_on_any_violation",
		InPath:    in,
		EvalTime:  "2026-01-15T00:00:00Z",
		MaxUnsafe: "7d",
		Format:    "json",
	})
	if err != nil {
		t.Fatal(err)
	}
	if want := time.Date(2026, 1, 15, 0, 0, 0, 0, time.UTC); !res.CheckedAt.Equal(want) {
		t.Fatalf("CheckedAt = %v, want %v", res.CheckedAt, want)
	}
}
