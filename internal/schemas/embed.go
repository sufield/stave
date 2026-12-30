// Package schemas embeds the canonical contract JSON Schemas in this
// directory tree. Edit them here; internal/contracts/schema serves them
// under the embedded/ path.
//
// The two patterns cover <kind>/<version>/<file>.json and the
// <kind>/<version>/<subdir>/<file>.json sub-schemas (asset-types). A new
// depth is opt-in.
package schemas

import "embed"

// FS holds the contract schema files.
//
//go:embed */*/*.json
//go:embed */*/*/*.json
var FS embed.FS

//go:embed asset-types.json
var assetTypesJSON []byte
