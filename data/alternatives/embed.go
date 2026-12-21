// Package alternatives embeds the canonical alternative-tool inventories in
// this directory. Edit them here; internal/adapters/coverage serves them
// under the embedded/ path.
package alternatives

import "embed"

// FS holds the inventory YAML files.
//
//go:embed *.yaml
var FS embed.FS
