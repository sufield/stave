package graph_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/sufield/stave/internal/platform/metadata"
	"github.com/sufield/stave/pkg/stave"
)

// TestGraphExportE2E builds the stave binary and runs
// `stave-reason graph export --output <assessment> --format json` against
// an existing H1 fixture, then validates the JSON graph output
// structure.
func TestGraphExportE2E(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("skipping: e2e graph export")
	}

	_, thisFile, _, _ := runtime.Caller(0)
	repoRoot := filepath.Join(filepath.Dir(thisFile), "..", "..", "..")

	// Use a dedicated, test-owned assessment fixture. Earlier this
	// test consumed testdata/e2e/.../expected.out.json directly, which
	// coupled it to the e2e golden-regeneration pipeline — when regen
	// produced non-JSON content the test failed with a confusing
	// parse error rather than a precise input-integrity error. Owning
	// the fixture under graph/testdata isolates this test from
	// upstream golden churn.
	assessment := filepath.Join(repoRoot, "internal", "adapters", "graph",
		"testdata", "assessment.json")
	if _, err := os.Stat(assessment); err != nil {
		t.Fatalf("graph assessment fixture not found: %s", assessment)
	}

	data, err := os.ReadFile(assessment)
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := stave.ExportAssessmentGraph(data, "json", assessment, time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("graph export: %v", err)
	}

	// Parse output.
	var g map[string]any
	if err := json.Unmarshal(stdout, &g); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}

	// Schema fields.
	if g["schema_version"] != "1" {
		t.Errorf("schema_version = %v, want 1", g["schema_version"])
	}
	if g["ontology_version"] != metadata.OntologyVersion {
		t.Errorf("ontology_version = %v, want %q", g["ontology_version"], metadata.OntologyVersion)
	}

	// Metadata.
	meta, ok := g["metadata"].(map[string]any)
	if !ok {
		t.Fatal("metadata missing or wrong type")
	}

	nodeCount := int(meta["node_count"].(float64))
	edgeCount := int(meta["edge_count"].(float64))

	if nodeCount < 10 {
		t.Errorf("node_count = %d, want >= 10", nodeCount)
	}
	if edgeCount < 10 {
		t.Errorf("edge_count = %d, want >= 10", edgeCount)
	}

	// Node type diversity.
	nodeTypes, ok := meta["node_types"].(map[string]any)
	if !ok {
		t.Fatal("node_types missing")
	}
	for _, want := range []string{"Finding", "Resource", "Control", "TenantScope"} {
		if _, exists := nodeTypes[want]; !exists {
			t.Errorf("missing node type: %s", want)
		}
	}

	// Edge type diversity.
	edgeTypes, ok := meta["edge_types"].(map[string]any)
	if !ok {
		t.Fatal("edge_types missing")
	}
	for _, want := range []string{"TARGETS", "BELONGS_TO_SCOPE"} {
		if _, exists := edgeTypes[want]; !exists {
			t.Errorf("missing edge type: %s", want)
		}
	}

	// Verify nodes array has correct structure.
	nodes, ok := g["nodes"].([]any)
	if !ok || len(nodes) == 0 {
		t.Fatal("nodes array missing or empty")
	}
	first := nodes[0].(map[string]any)
	for _, field := range []string{"id", "type", "standard", "standard_type", "properties"} {
		if _, exists := first[field]; !exists {
			t.Errorf("node missing field: %s", field)
		}
	}

	// Verify edges array.
	edges, ok := g["edges"].([]any)
	if !ok || len(edges) == 0 {
		t.Fatal("edges array missing or empty")
	}
	firstEdge := edges[0].(map[string]any)
	for _, field := range []string{"from", "to", "type"} {
		if _, exists := firstEdge[field]; !exists {
			t.Errorf("edge missing field: %s", field)
		}
	}
}
