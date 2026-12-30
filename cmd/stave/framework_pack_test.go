package main

import (
	"encoding/json"
	"slices"
	"testing"
)

// `--pack hipaa` runs the controls mapped to HIPAA, and plan lists them.
func TestFrameworkPackCanBeSelected(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("runs the stave binary")
	}
	const obs = "../../examples/demo-s3-hipaa-compliance/fixtures/observations"
	out, exit := runStave(t, "apply", "--pack", "hipaa", "--observations", obs, "--eval-time", "2026-01-15T00:00:00Z", "--format", "json", "--include-atomic")
	var got struct {
		Findings []struct {
			ID         string            `json:"control_id"`
			Compliance map[string]string `json:"control_compliance"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(out, &got); err != nil || exit != 3 || len(got.Findings) == 0 {
		t.Fatalf("exit %d, %d findings, %v; want 3 and findings", exit, len(got.Findings), err)
	}
	for _, f := range got.Findings {
		if f.Compliance["hipaa"] == "" {
			t.Errorf("%s isn't mapped to hipaa", f.ID)
		}
	}

	out, _ = runStave(t, "plan", "--packs", "--format", "json")
	var packs []struct {
		Name     string   `json:"name"`
		Controls []string `json:"controls"`
	}
	if err := json.Unmarshal(out, &packs); err != nil {
		t.Fatal(err)
	}
	var names, hipaa []string
	for _, p := range packs {
		names = append(names, p.Name)
		if p.Name == "hipaa" {
			hipaa = p.Controls
		}
	}
	for _, want := range []string{"entropy", "hipaa", "pci_dss_v4.0", "quick", "soc2"} {
		if !slices.Contains(names, want) {
			t.Errorf("plan --packs lists %v, not %s", names, want)
		}
	}
	if !slices.Contains(hipaa, "CTL.S3.PUBLIC.001") || slices.Contains(hipaa, "CTL.S3.ENCRYPT.003") {
		t.Errorf("hipaa has %d controls, want CTL.S3.PUBLIC.001 and not CTL.S3.ENCRYPT.003, which isn't mapped", len(hipaa))
	}
	if _, exit := runStave(t, "plan", "--pack", "hipaa"); exit != 0 {
		t.Errorf("plan --pack hipaa: exit %d, want 0", exit)
	}
	if _, exit := runStave(t, "apply", "--pack", "hippa", "--observations", obs); exit != 2 {
		t.Errorf("unknown pack: exit %d, want 2", exit)
	}
}
