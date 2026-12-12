package engine

import (
	"testing"
	"time"

	"github.com/sufield/stave/internal/core/asset"
)

// run.evaluated_state is a required enum in the output schema, while
// `source` is optional on input. A snapshot without it must not produce "".
func TestEvaluatedState(t *testing.T) {
	t1 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	t2 := t1.Add(time.Hour)
	cases := []struct {
		name  string
		snaps []asset.Snapshot
		want  string
	}{
		{"no snapshots", nil, ""},
		{"source missing", []asset.Snapshot{{CapturedAt: t1}}, "deployed"},
		{"newest declares", []asset.Snapshot{{CapturedAt: t1, Source: "local"}, {CapturedAt: t2, Source: "planned"}}, "planned"},
		{"newest without source", []asset.Snapshot{{CapturedAt: t1, Source: "local"}, {CapturedAt: t2}}, "local"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := evaluatedState(tc.snaps); got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}
