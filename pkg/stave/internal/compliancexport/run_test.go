package compliancexport

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/sufield/stave/internal/core/evidence"
)

func TestComputeOutcome_NothingEvaluatedIsNotSatisfied(t *testing.T) {
	vacuous := &evidence.ProfileAssessment{TotalRequirements: 3, NotEvaluatedCount: 3}
	if got := computeOutcome([]*evidence.ProfileAssessment{vacuous}); got != OutcomeNotEvaluated {
		t.Fatalf("all requirements not evaluated: got %v, want OutcomeNotEvaluated", got)
	}
	partial := &evidence.ProfileAssessment{TotalRequirements: 3, NotEvaluatedCount: 2, MetCount: 1}
	if got := computeOutcome([]*evidence.ProfileAssessment{partial}); got != OutcomeSatisfied {
		t.Fatalf("one met, rest not evaluated: got %v, want OutcomeSatisfied", got)
	}
}

// Run must evaluate with the embedded catalog wherever it is started,
// not depend on a ./controls folder next to the binary or in cwd.
func TestRun_UsesBuiltinCatalogFromAnyDirectory(t *testing.T) {
	dir := t.TempDir()
	snap := filepath.Join(dir, "bundle.json")
	const body = `{"schema_version":"obs.v0.1","snapshots":[{"schema_version":"obs.v0.1",
"captured_at":"2026-01-15T00:00:00Z","source":"deployed","assets":[{"id":"arn:aws:s3:::b",
"type":"aws_s3_bucket","vendor":"aws","properties":{"storage":{"kind":"bucket",
"versioning":{"enabled":false}}}}]}]}`
	if err := os.WriteFile(snap, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	res, err := Run(context.Background(), &Config{SnapshotPath: snap, ProfileIDs: []string{"hipaa"}, Format: "json"})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Outcome == OutcomeNotEvaluated {
		t.Fatal("no requirement evaluated: built-in catalog was not loaded")
	}
}
