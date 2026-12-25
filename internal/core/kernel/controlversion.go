package kernel

import (
	"errors"
	"strings"

	"golang.org/x/mod/semver"
)

// ControlSpecVersion is the newest control spec version this Stave supports.
// Policy: internal/controls/MIGRATION.md.
const ControlSpecVersion = "v1.1.0"

var (
	// ErrControlVersionUnsupported marks a dsl_version that is malformed or of another major version.
	ErrControlVersionUnsupported = errors.New("unsupported control dsl_version")
	// ErrControlVersionNewer marks a dsl_version whose minor is newer than ControlSpecVersion.
	ErrControlVersionNewer = errors.New("control dsl_version is newer than this Stave supports")
)

// ParseControlVersion turns a dsl_version ("ctrl.v1" or "ctrl.v1.MINOR.PATCH")
// into its canonical semver ("v1.0.0", "v1.1.0", ...).
func ParseControlVersion(s string) (string, error) {
	v, ok := strings.CutPrefix(s, "ctrl.")
	if !ok {
		return "", ErrControlVersionUnsupported
	}
	if v == "v1" { // the only shorthand
		return "v1.0.0", nil
	}
	if !semver.IsValid(v) || semver.Canonical(v) != v || semver.Prerelease(v) != "" || semver.Major(v) != "v1" {
		return "", ErrControlVersionUnsupported
	}
	if semver.Compare(semver.MajorMinor(v), semver.MajorMinor(ControlSpecVersion)) > 0 {
		return "", ErrControlVersionNewer
	}
	return v, nil
}
