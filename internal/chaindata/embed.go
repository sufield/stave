// Package chaindata serves the built-in chain YAML files.
//
// The files live in internal/chains (embedded there by package chains).
// FS presents them under "embedded/", the path every loader and the
// public library already use.
package chaindata

import (
	"io/fs"

	"github.com/sufield/stave/internal/chains"
	"github.com/sufield/stave/internal/platform/prefixfs"
)

// FS provides read-only access to the built-in chain YAML files as
// embedded/<name>.yaml.
var FS fs.FS = prefixfs.New("embedded", chains.FS)
