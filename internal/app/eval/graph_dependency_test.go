package eval

import (
	"os"
	"path/filepath"
	"testing"

	policy "github.com/sufield/stave/internal/core/controldef"
)

func TestGraphDependencyResolver(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "reachable_resource.csv"), []byte("a\tb\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "empty_rel.csv"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		dir, source string
		want        policy.DependencyStatus
	}{
		{"", "reasoning.souffle.reachable_resource", policy.DependencyNotRun},
		{dir, "reasoning.souffle.reachable_resource", policy.DependencyRanOK},
		{dir, "reasoning.souffle.empty_rel", policy.DependencyRanEmpty},
		{dir, "reasoning.souffle.missing_rel", policy.DependencyNotRun},
		{dir, "observation.scp_policy_parser", policy.DependencyUnknown},
	}
	for _, c := range cases {
		if got := (graphDependencyResolver{dir: c.dir}).Status(c.source); got != c.want {
			t.Errorf("dir=%q source=%s: got %v, want %v", c.dir, c.source, got, c.want)
		}
	}
}
