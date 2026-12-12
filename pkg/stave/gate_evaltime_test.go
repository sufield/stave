package stave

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
	// A minimal evaluation with no findings is enough for fail_on_any_violation.
	in := filepath.Join(t.TempDir(), "eval.json")
	body := `{"schema_version":"out.v0.1","kind":"ASSESSMENT","run":{},"summary":{"total_assets":0,"exposed_resources":0,"violations":0},"findings":[]}`
	if err := os.WriteFile(in, []byte(body), 0o600); err != nil {
		t.Fatal(err)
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
