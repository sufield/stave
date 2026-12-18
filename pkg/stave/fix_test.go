package stave

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

const fixLoopFixture = "../../testdata/e2e/e2e-s3-verify"

// RunFixLoop and FixFinding back the remediation tool outside this
// repository; this covers both on the e2e-s3-verify fixture.
func TestRunFixLoopAndFixFinding(t *testing.T) {
	outDir := t.TempDir()
	hasViolations, err := RunFixLoop(context.Background(), FixLoopConfig{
		BeforeDir:   filepath.Join(fixLoopFixture, "before"),
		AfterDir:    filepath.Join(fixLoopFixture, "after"),
		ControlsDir: filepath.Join(fixLoopFixture, "controls"),
		OutDir:      outDir,
		MaxUnsafe:   "168h",
		EvalTime:    "2026-01-11T00:00:00Z",
		Force:       true,
	}, &bytes.Buffer{}, &bytes.Buffer{})
	if err != nil {
		t.Fatalf("RunFixLoop: %v", err)
	}
	if hasViolations {
		t.Fatal("expected no remaining violations for e2e-s3-verify")
	}
	for _, name := range []string{"evaluation.before.json", "evaluation.after.json", "verification.json", "remediation-report.json"} {
		if _, err := os.Stat(filepath.Join(outDir, name)); err != nil {
			t.Fatalf("expected %s: %v", name, err)
		}
	}

	var report struct {
		Passed       bool `json:"pass"`
		Verification struct {
			Remediated int `json:"remediated"`
		} `json:"verification"`
	}
	data, err := os.ReadFile(filepath.Join(outDir, "remediation-report.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &report); err != nil {
		t.Fatalf("parse remediation report: %v", err)
	}
	if !report.Passed || report.Verification.Remediated == 0 {
		t.Fatalf("expected a passing report with a remediated finding, got %+v", report)
	}

	before := filepath.Join(outDir, "evaluation.before.json")
	var eval struct {
		Findings []struct {
			ControlID string `json:"control_id"`
			AssetID   string `json:"asset_id"`
		} `json:"findings"`
	}
	data, err = os.ReadFile(before)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &eval); err != nil || len(eval.Findings) == 0 {
		t.Fatalf("no findings in before evaluation: %v", err)
	}
	out, err := FixFinding(context.Background(), before, eval.Findings[0].ControlID+"@"+eval.Findings[0].AssetID)
	if err != nil {
		t.Fatalf("FixFinding: %v", err)
	}
	if !json.Valid(out) {
		t.Fatalf("FixFinding output is not JSON: %s", out)
	}
}
