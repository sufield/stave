// Package chains embeds the canonical built-in chain definitions in this
// directory. Edit the YAML here; internal/chaindata serves it to the rest
// of Stave under the embedded/ path.
package chains

import "embed"

// FS holds every chain YAML file in this directory.
//
//go:embed *.yaml
var FS embed.FS
