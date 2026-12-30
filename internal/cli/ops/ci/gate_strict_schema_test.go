package ci

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sufield/stave/pkg/stave"
)

// The gate is a trust boundary: an evaluation file that is not a valid
// out.v0.1 document (hand-written, truncated, stubbed) must be rejected,
// never read as "no findings" and passed.
func TestRunGateResult_RejectsForgedEvaluation(t *testing.T) {
	for name, body := range map[string]string{
		"forged empty findings":    `{"kind":"ASSESSMENT","findings":[]}`,
		"stub without run/summary": `{"schema_version":"out.v0.1","kind":"ASSESSMENT","findings":[]}`,
	} {
		t.Run(name, func(t *testing.T) {
			in := filepath.Join(t.TempDir(), "eval.json")
			if err := os.WriteFile(in, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			_, _, res, err := RunGateResult(context.Background(), GateRunConfig{
				Policy:    "fail_on_any_violation",
				InPath:    in,
				EvalTime:  "2026-01-15T00:00:00Z",
				MaxUnsafe: "7d",
				Format:    "json",
			})
			if err == nil {
				t.Fatalf("gate accepted a forged evaluation (passed=%v), want a schema error", res != nil && res.Passed)
			}
			if !errors.Is(err, stave.ErrInvalidInput) {
				t.Errorf("error %v does not wrap ErrInvalidInput (exit 2)", err)
			}
		})
	}
}

// A real evaluation written by `stave apply` still passes through the gate.
func TestRunGateResult_AcceptsRealEvaluation(t *testing.T) {
	in := filepath.Join("..", "..", "..", "..", "testdata", "e2e", "e2e-s3-golden-path", "expected.out.json")
	if _, err := os.Stat(in); err != nil {
		t.Fatalf("fixture missing: %v", err)
	}
	_, _, res, err := RunGateResult(context.Background(), GateRunConfig{
		Policy:    "fail_on_any_violation",
		InPath:    in,
		EvalTime:  "2026-01-15T00:00:00Z",
		MaxUnsafe: "7d",
		Format:    "json",
	})
	if err != nil {
		t.Fatalf("gate rejected a real evaluation: %v", err)
	}
	if res == nil {
		t.Fatal("nil result")
	}
}

// --in - reads the evaluation from stdin: the same verdict as the file,
// and the same strict schema (a forged document on stdin is rejected).
func TestRunGateResult_Stdin(t *testing.T) {
	in := filepath.Join("..", "..", "..", "..", "testdata", "e2e", "e2e-s3-golden-path", "expected.out.json")
	data, err := os.ReadFile(in)
	if err != nil {
		t.Fatalf("fixture missing: %v", err)
	}
	run := func(cfg GateRunConfig) (*stave.GateResult, error) {
		cfg.Policy, cfg.EvalTime, cfg.MaxUnsafe, cfg.Format = "fail_on_any_violation", "2026-01-15T00:00:00Z", "7d", "json"
		_, _, res, err := RunGateResult(context.Background(), cfg)
		return res, err
	}
	fromFile, err := run(GateRunConfig{InPath: in})
	if err != nil {
		t.Fatal(err)
	}
	fromStdin, err := run(GateRunConfig{InPath: "-", Stdin: bytes.NewReader(data)})
	if err != nil {
		t.Fatalf("stdin: %v", err)
	}
	if fromStdin.Passed != fromFile.Passed || fromStdin.CurrentViolations != fromFile.CurrentViolations {
		t.Fatalf("stdin verdict %+v differs from file verdict %+v", fromStdin, fromFile)
	}
	_, err = run(GateRunConfig{InPath: "-", Stdin: strings.NewReader(`{"kind":"ASSESSMENT","findings":[]}`)})
	if !errors.Is(err, stave.ErrInvalidInput) {
		t.Fatalf("forged stdin: want ErrInvalidInput, got %v", err)
	}
}
