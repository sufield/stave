// Package version provides build version information for the stave binary.
package version

import (
	"runtime/debug"
	"strings"
	"time"
)

// String is the build version. Release builds set it with ldflags:
//
//	go build -ldflags "-X github.com/sufield/stave/internal/version.String=v0.0.4"
//
// Otherwise it is resolved from the build info Go embeds: the module
// version for `go install …@v0.0.4` (or a pseudo-version, which carries a
// timestamp, for `@main`), else the commit time and revision of a local
// build, e.g. "edge-20261214T005630Z-e33a711".
var String = "dev"

// BuildTime is set via ldflags at build time (RFC3339).
var BuildTime = ""

func init() {
	if info, ok := debug.ReadBuildInfo(); ok {
		String = resolve(String, info)
	}
}

// resolve keeps an ldflags-set release version, else derives one from the
// build info. "dev" and "edge" are placeholders, not versions.
func resolve(set string, info *debug.BuildInfo) string {
	if set != "dev" && set != "edge" {
		return set
	}
	if v := info.Main.Version; v != "" && v != "(devel)" {
		return v
	}
	var rev, at string
	dirty := false
	for _, s := range info.Settings {
		switch s.Key {
		case "vcs.revision":
			rev = s.Value
		case "vcs.time":
			at = s.Value
		case "vcs.modified":
			dirty = s.Value == "true"
		}
	}
	if at == "" {
		return set
	}
	out := "edge-" + at
	if t, err := time.Parse(time.RFC3339, at); err == nil {
		out = "edge-" + t.UTC().Format("20060102T150405Z")
	}
	if rev != "" {
		out += "-" + rev[:min(7, len(rev))]
	}
	if dirty {
		out += "-dirty"
	}
	return strings.TrimSpace(out)
}
