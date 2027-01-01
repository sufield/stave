package controldef

import (
	"maps"
	"slices"
	"strings"

	"github.com/sufield/stave/internal/core/asset"
	"github.com/sufield/stave/internal/core/diag"
	"github.com/sufield/stave/internal/core/kernel"
	"github.com/sufield/stave/internal/core/predicate"
)

// MissingParamReferences identifies parameter names used in rules but
// missing from the control's params definition. Returns a sorted,
// deduplicated list of missing keys.
func (p UnsafePredicate) MissingParamReferences(params ControlParams) []string {
	missingSet := make(map[string]struct{})

	p.Walk(func(rule PredicateRule) {
		if rule.ValueFromParam.IsZero() {
			return
		}
		key := rule.ValueFromParam.String()
		if !params.HasKey(key) {
			missingSet[key] = struct{}{}
		}
	})

	if len(missingSet) == 0 {
		return nil
	}

	return slices.Sorted(maps.Keys(missingSet))
}

// CheckEffectiveness identifies controls that never triggered across the
// provided dataset. This is a diagnostic tool to find misconfigured or
// obsolete rules.
func CheckEffectiveness(controls []ControlDefinition, snapshots []asset.Snapshot, eval PredicateEval) []diag.Finding {
	if eval == nil {
		return nil
	}

	var issues []diag.Finding
	for i := range controls {
		ctl := &controls[i]
		if !isTriggered(ctl, snapshots, eval) {
			issues = append(issues, diag.NewFinding(diag.RuleControlNeverMatches).
				Warning().
				Remediation("Check predicate field paths or verify if all resources are currently safe.").
				Attributes(ctl.issueContext(nil)).
				Build())
		}
	}
	return issues
}

// isTriggered determines if a control matches at least one asset.
// Short-circuits on the first match. Pointer receiver so the
// 584-byte ControlDefinition isn't copied per call (gocritic
// hugeParam threshold) — the eval boundary still takes the
// struct by value because the PredicateEval signature is locked
// by every callsite in the engine.
func isTriggered(ctl *ControlDefinition, snapshots []asset.Snapshot, eval PredicateEval) bool {
	for _, snap := range snapshots {
		for _, a := range snap.Assets {
			if !ctl.AppliesToAssetType(a.Type) {
				continue
			}
			unsafe, err := eval(ctl, a, snap.Identities)
			if err == nil && unsafe {
				return true
			}
		}
	}
	return false
}

// NamedAssetTypes returns the asset types that controls list. A control that
// lists none applies to every type, so it says nothing about which are known.
func NamedAssetTypes(controls []ControlDefinition) map[kernel.AssetType]bool {
	named := make(map[kernel.AssetType]bool)
	for i := range controls {
		for _, t := range controls[i].ApplicableAssetTypes {
			named[t] = true
		}
	}
	return named
}

// UnknownAssetTypes returns, sorted, the types of the snapshots' assets that
// no control applies to. A control that lists no types applies to a type when
// it reads a field of one of its assets.
func UnknownAssetTypes(controls []ControlDefinition, snapshots []asset.Snapshot) []kernel.AssetType {
	named := NamedAssetTypes(controls)
	var untyped []*ControlDefinition
	for i := range controls {
		if !controls[i].HasApplicableAssetTypes() {
			untyped = append(untyped, &controls[i])
		}
	}
	unknown := make(map[kernel.AssetType]bool)
	for i := range snapshots {
		for _, a := range snapshots[i].Assets {
			if named[a.Type] {
				continue
			}
			if slices.ContainsFunc(untyped, func(c *ControlDefinition) bool { return c.ReadsAnyFieldOf(a) }) {
				named[a.Type] = true
				delete(unknown, a.Type)
				continue
			}
			unknown[a.Type] = true
		}
	}
	return slices.Sorted(maps.Keys(unknown))
}

// AssetTypesByKind returns, for each asset type that no control lists, the kinds
// of its assets that controls require, with the asset types those controls list
// (sorted). A control requires a kind with a top-level "all" rule on a field
// that ends in ".kind"; the asset must have the same value in the same field.
func AssetTypesByKind(controls []ControlDefinition, snapshots []asset.Snapshot) map[kernel.AssetType]map[string][]kernel.AssetType {
	type fieldKind struct{ field, kind string }
	required := make(map[fieldKind][]kernel.AssetType)
	fields := make(map[string][]string) // field -> its parts
	for i := range controls {
		for j := range controls[i].UnsafePredicate.All {
			r := &controls[i].UnsafePredicate.All[j]
			kind, ok := r.Value.Raw().(string)
			field := r.Field.String()
			if ok && r.Op == predicate.OpEq && strings.HasSuffix(field, ".kind") && controls[i].HasApplicableAssetTypes() {
				key := fieldKind{field, kind}
				required[key] = append(required[key], controls[i].ApplicableAssetTypes...)
				fields[field] = r.Field.Parts()
			}
		}
	}

	named := NamedAssetTypes(controls)
	out := make(map[kernel.AssetType]map[string][]kernel.AssetType)
	for i := range snapshots {
		for _, a := range snapshots[i].Assets {
			if named[a.Type] {
				continue
			}
			props := a.Map()
			for field, parts := range fields {
				v, _ := resolvePropertyValue(props, parts)
				kind, _ := v.(string)
				types := required[fieldKind{field, kind}]
				if len(types) == 0 {
					continue
				}
				if out[a.Type] == nil {
					out[a.Type] = make(map[string][]kernel.AssetType)
				}
				all := slices.Concat(out[a.Type][kind], types)
				slices.Sort(all)
				out[a.Type][kind] = slices.Compact(all)
			}
		}
	}
	return out
}

// --- Recursive Traversal Methods ---

// Walk performs a depth-first traversal of all rules within the predicate.
// Used by: stave-utils.
func (p UnsafePredicate) Walk(visit func(PredicateRule)) {
	for i := range p.Any {
		r := &p.Any[i]
		r.Walk(visit)
	}
	for i := range p.All {
		r := &p.All[i]
		r.Walk(visit)
	}
}

// Walk visits the current rule and recursively visits all child rules.
func (r PredicateRule) Walk(visit func(PredicateRule)) {
	visit(r)
	for i := range r.Any {
		child := &r.Any[i]
		child.Walk(visit)
	}
	for i := range r.All {
		child := &r.All[i]
		child.Walk(visit)
	}
}

// ReadsAnyFieldOf reports whether the control's predicate reads at least
// one field the asset has. A control that applies to an asset but reads
// none of its fields can only pass vacuously: every comparison sees an
// absent field. Such a pass is not evidence about the asset. A control
// with no field rules (a strategy that does not use the predicate)
// counts as reading the asset. Rules on id, type or vendor alone do not.
func (ctl *ControlDefinition) ReadsAnyFieldOf(a asset.Asset) bool {
	if ctl == nil {
		return false
	}
	props := a.Map()
	hasRules, reads := false, false
	ctl.UnsafePredicate.Walk(func(r PredicateRule) {
		if reads || r.Field.IsZero() {
			return
		}
		hasRules = true
		parts := r.Field.Parts()
		if len(parts) == 1 && identityKeys[parts[0]] {
			return // id, type and vendor identify the asset; they are not configuration
		}
		if _, found := resolvePropertyValue(props, parts); found {
			reads = true
		}
	})
	return reads || !hasRules
}

// FieldValue returns the value r's field holds in props (as Asset.Map
// returns it) and whether it is present. isConfig is false for a rule
// with no field and for id, type and vendor, which identify the asset
// rather than configure it.
func (r PredicateRule) FieldValue(props map[string]any) (v any, ok bool, isConfig bool) {
	if r.Field.IsZero() {
		return nil, false, false
	}
	parts := r.Field.Parts()
	if len(parts) == 1 && identityKeys[parts[0]] {
		return nil, false, false
	}
	v, ok = resolvePropertyValue(props, parts)
	return v, ok, true
}

// IdentitiesField names the identities of the snapshot in a rule. It is the
// only field that isn't a property of the asset.
const IdentitiesField = "identities"

// identityKeys are the top-level keys Asset.Map adds beside the properties.
var identityKeys = map[string]bool{"id": true, "type": true, "vendor": true}
