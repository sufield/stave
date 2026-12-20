package stave

import "github.com/sufield/stave/internal/platform/fsutil"

// ReadFileLimited reads a file with Stave's input size limit (256 MiB by
// default), so a runaway file fails instead of exhausting memory.
//
// Callers: outside this repository, in controls-lint, remediation.
// Used by: stave-utils.
func ReadFileLimited(path string) ([]byte, error) {
	return fsutil.ReadFileLimited(path) //nolint:wrapcheck // returns *PathError or the size-limit error unchanged
}
