package cmd

import "testing"

func TestBootstrapPipeline_OrderAndCount(t *testing.T) {
	app := &App{}
	phases := app.bootstrapPipeline()
	if len(phases) != 5 {
		t.Fatalf("expected 5 phases, got %d", len(phases))
	}
	expected := []string{"context", "config", "validate", "logging", "enrich"}
	for i, p := range phases {
		if p.Name != expected[i] {
			t.Errorf("phase %d: got %q, want %q", i, p.Name, expected[i])
		}
	}
}
