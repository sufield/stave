package schema

import "github.com/sufield/stave/internal/schemas"

// AssetField looks up a dotted properties path in the asset type's
// observation schema (see schemas.AssetField). It is here so adapters can
// use it without importing internal/schemas.
func AssetField(assetType, field string) (typ string, declared, known bool) {
	return schemas.AssetField(assetType, field)
}
