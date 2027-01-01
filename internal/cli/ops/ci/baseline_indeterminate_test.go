package ci

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// `ci baseline check` must not report "no new findings" as clean when
// the evaluation proved nothing: the gate exits 5 for the same input.
func TestEvaluationIndeterminateCount(t *testing.T) {
	src := filepath.Join("..", "..", "..", "..", "testdata", "e2e", "e2e-s3-golden-path", "expected.out.json")
	data, err := os.ReadFile(src)
	if err != nil {
		t.Fatalf("fixture: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	doc["findings"], doc["status"] = []any{}, "INCONCLUSIVE"
	data, err = json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	in := filepath.Join(t.TempDir(), "eval.json")
	if err := os.WriteFile(in, data, 0o600); err != nil {
		t.Fatal(err)
	}

	n, err := evaluationIndeterminateCount(context.Background(), in)
	if err != nil {
		t.Fatalf("evaluationIndeterminateCount: %v", err)
	}
	if n == 0 {
		t.Fatal("indeterminate = 0, want > 0 for the golden-path evaluation")
	}
}
