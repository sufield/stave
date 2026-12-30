package schema

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/sufield/stave/internal/core/kernel"
	"github.com/sufield/stave/internal/schemas"
	"github.com/sufield/stave/internal/util/suggest"
)

// AssetField looks up a dotted properties path in the asset type's
// observation schema (see schemas.AssetField). It is here so adapters can
// use it without importing internal/schemas.
func AssetField(assetType, field string) (typ string, declared, known bool) {
	return schemas.AssetField(assetType, field)
}

// AssetKinds returns the kind fields of an asset type with their allowed values
// (see schemas.AssetKinds).
func AssetKinds(assetType string) map[string][]string { return schemas.AssetKinds(assetType) }

// maxAssetTypeEdits is how far a misspelled asset type may be from a known one.
const maxAssetTypeEdits = 3

// maxTypesListed is how many asset types a hint names before it counts them.
const maxTypesListed = 3

// AssetTypeHint says what may be wrong with an asset type that no control
// applies to, or returns "". byKind holds the types that controls list for the
// kinds of its assets (policy.AssetTypesByKind). A kind is better evidence than
// a similar spelling, so that is suggested only without one.
func AssetTypeHint(assetType string, byKind map[string][]kernel.AssetType) string {
	var hints []string
	for _, kind := range slices.Sorted(maps.Keys(byKind)) {
		types := byKind[kind]
		list := fmt.Sprintf("%d other types", len(types))
		if len(types) <= maxTypesListed {
			names := make([]string, len(types))
			for i, t := range types {
				names[i] = string(t)
			}
			list = strings.Join(names, ", ")
		}
		hints = append(hints, "Controls for kind "+kind+" apply to "+list+".")
	}
	if len(hints) > 0 {
		return strings.Join(hints, " ")
	}
	if near := suggestAssetType(assetType); near != "" {
		return "Did you mean " + near + "?"
	}
	return ""
}

// suggestAssetType returns the known asset type that assetType probably
// misspells, or "". It has the same provider and at most maxAssetTypeEdits
// edits. It also has the same service, unless the service of assetType is not
// known: aws_rds_cluster is close to aws_eks_cluster, but not a misspelling.
func suggestAssetType(assetType string) string {
	if _, _, known := schemas.AssetField(assetType, ""); known {
		return ""
	}
	provider, service := providerAndService(assetType)
	var sameProvider, sameService []string
	for _, t := range schemas.AssetTypes() {
		p, s := providerAndService(t)
		if p != provider {
			continue
		}
		sameProvider = append(sameProvider, t)
		if s == service {
			sameService = append(sameService, t)
		}
	}
	candidates := sameService
	if len(sameService) == 0 { // not a known service
		candidates = sameProvider
	}
	near := suggest.Closest(assetType, candidates)
	if near == "" || suggest.Distance(assetType, near) > maxAssetTypeEdits {
		return ""
	}
	return near
}

// providerAndService splits an asset type: aws_rds_instance is aws and rds.
func providerAndService(assetType string) (provider, service string) {
	provider, rest, _ := strings.Cut(assetType, "_")
	service, _, _ = strings.Cut(rest, "_")
	return provider, service
}
