package main

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

// Without --include-atomic, a report shows an attack chain in place of its
// single findings. That is no reason to refuse it: the gate must fail it.
func TestGateFailsReportWhereChainsReplaceFindings(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("runs the stave binary")
	}
	dir := t.TempDir()
	eval, exit := runStave(t, "apply", "-o", filepath.Join(sanitizeFixture, "obs"), "--eval-time", "2026-01-15T00:00:00Z", "--format", "json")
	var doc struct {
		Findings []json.RawMessage `json:"findings"`
		Chains   []json.RawMessage `json:"chain_findings"`
		Omitted  int               `json:"violations_omitted"`
	}
	if err := json.Unmarshal(eval, &doc); err != nil {
		t.Fatal(err)
	}
	if exit != 3 || len(doc.Findings) != 0 || len(doc.Chains) == 0 || doc.Omitted == 0 {
		t.Fatalf("exit %d, %d findings, %d chains, %d left out: this must be a report where chains replace the findings", exit, len(doc.Findings), len(doc.Chains), doc.Omitted)
	}
	in, base := filepath.Join(dir, "eval.json"), filepath.Join(dir, "baseline.json")
	writeFile(t, in, eval)
	writeFile(t, base, []byte(`{"schema_version":"baseline.v0.1","kind":"baseline","created_at":"2026-01-01T00:00:00Z","findings":[]}`))
	if code, out := staveOut(t, dir, nil, "ci", "gate", "--policy", "fail_on_any_violation", "--in", in); code != 3 || strings.Contains(out, "left out:") {
		t.Errorf("exit %d, want 3:\n%s", code, out)
	}
	// A baseline compares single findings, and the report doesn't have them.
	code, out := staveOut(t, dir, nil, "ci", "gate", "--policy", "fail_on_new_violation", "--in", in, "--baseline", base)
	if code != 2 || !strings.Contains(out, "--include-atomic") {
		t.Errorf("exit %d, want 2 and the flag to use:\n%s", code, out)
	}
}
