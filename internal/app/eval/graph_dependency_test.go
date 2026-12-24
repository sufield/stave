package eval

import (
	"testing"

	policy "github.com/sufield/stave/internal/core/controldef"
)

func TestGraphDependencyResolver(t *testing.T) {
	cases := []struct {
		source string
		want   policy.DependencyStatus
	}{
		{"reasoning.souffle.reachable_resource", policy.DependencyNotRun},
		{"observation.scp_policy_parser", policy.DependencyUnknown},
	}
	for _, c := range cases {
		if got := (graphDependencyResolver{}).Status(c.source); got != c.want {
			t.Errorf("source=%s: got %v, want %v", c.source, got, c.want)
		}
	}
}
