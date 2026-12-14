package version

import (
	"runtime/debug"
	"testing"
)

func TestResolve(t *testing.T) {
	vcs := []debug.BuildSetting{
		{Key: "vcs.revision", Value: "e33a711a684d0fb22ac34cc3cdfed2c0e6400d8c"},
		{Key: "vcs.time", Value: "2026-12-14T00:56:30Z"},
		{Key: "vcs.modified", Value: "true"},
	}
	for _, tc := range []struct {
		name, set, mod string
		settings       []debug.BuildSetting
		want           string
	}{
		{"release ldflags wins", "v0.0.5", "v0.0.4", nil, "v0.0.5"},
		{"go install of a tag", "dev", "v0.0.4", nil, "v0.0.4"},
		{"go install of main", "dev", "v0.0.5-0.20261214005630-e33a711a684d", nil, "v0.0.5-0.20261214005630-e33a711a684d"},
		{"local build", "edge", "(devel)", vcs, "edge-20261214T005630Z-e33a711-dirty"},
		{"no build info", "dev", "(devel)", nil, "dev"},
	} {
		info := &debug.BuildInfo{Main: debug.Module{Version: tc.mod}, Settings: tc.settings}
		if got := resolve(tc.set, info); got != tc.want {
			t.Errorf("%s: resolve = %q, want %q", tc.name, got, tc.want)
		}
	}
}
