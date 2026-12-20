// Package controldata serves the built-in control YAML files.
//
// The files live in internal/controls (embedded there by package
// controls). FS presents them under "embedded/", the path every loader
// and the public BuiltinControlsFS contract already use.
package controldata

import (
	"io/fs"

	"github.com/sufield/stave/internal/controls"
	"github.com/sufield/stave/internal/platform/prefixfs"
)

// FS provides read-only access to the built-in control YAML files as
// embedded/<service>/....
var FS fs.FS = prefixfs.New("embedded", controls.FS)
