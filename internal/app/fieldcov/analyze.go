// Package fieldcov analyzes observation field coverage against control
// predicates. It detects controls that cannot evaluate because required
// fields are missing from snapshots, and identifies silent-risk controls
// where missing fields could produce false PASS verdicts.
package fieldcov

import (
	"cmp"
	"slices"
	"strings"

	"github.com/sufield/stave/internal/core/asset"
	policy "github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/internal/core/kernel"
	"github.com/sufield/stave/internal/core/predicate"
	"github.com/sufield/stave/internal/util/sets"
)

// Classification describes a control's evaluability status.
type Classification string

const (
	// Evaluable means all referenced fields are present.
	Evaluable Classification = "EVALUABLE"
	// Incomplete means some fields are missing — INCOMPLETE verdict expected.
	Incomplete Classification = "INCOMPLETE"
	// SilentRisk means missing fields could produce a false PASS.
	SilentRisk Classification = "SILENT_RISK"
	// NoAssets means no assets of the required type exist in the snapshot.
	NoAssets Classification = "NO_ASSETS"
	// NotApplicable means assets exist but a kind-gate discriminator
	// excludes them — e.g. a provisioned-only MSK control against a
	// serverless observation.
	NotApplicable Classification = "NOT_APPLICABLE"
)

// FieldPath represents a resource property field path string.
type FieldPath string

// String returns the underlying string representation of the field path.
func (f FieldPath) String() string {
	return string(f)
}

// MissingFields represents a domain collection of FieldPath items with query methods.
type MissingFields []FieldPath

// Strings returns the raw string slice representation of missing fields.
func (mf MissingFields) Strings() []string {
	if len(mf) == 0 {
		return nil
	}
	out := make([]string, len(mf))
	for i, f := range mf {
		out[i] = string(f)
	}
	return out
}

// Len returns the number of missing field paths in the collection.
func (mf MissingFields) Len() int {
	return len(mf)
}

// Contains reports whether the given field path is present in the collection.
func (mf MissingFields) Contains(field FieldPath) bool {
	return slices.Contains(mf, field)
}

// HasPrefix reports whether any missing field path starts with the given prefix.
func (mf MissingFields) HasPrefix(prefix string) bool {
	for _, f := range mf {
		if strings.HasPrefix(string(f), prefix) {
			return true
		}
	}
	return false
}

// ControlResult holds the coverage analysis for a single control.
type ControlResult struct {
	ControlID      kernel.ControlID `json:"control_id"`
	Severity       policy.Severity  `json:"severity"`
	Classification Classification   `json:"classification"`
	MissingFields  MissingFields    `json:"missing_fields,omitempty"`
	AssetType      kernel.AssetType `json:"asset_type,omitempty"`
	Risk           string           `json:"risk,omitempty"`
}

// ControlResults represents a collection of ControlResult items with query methods.
type ControlResults []ControlResult

// AnalyzeInput holds the data needed for coverage analysis.
type AnalyzeInput struct {
	Controls  []policy.ControlDefinition
	Snapshots []asset.Snapshot
}

// Analyze classifies every control against the fields the snapshots carry,
// one result per control sorted by control ID. It counts nothing: aggregate
// the rows downstream.
func Analyze(input AnalyzeInput) ControlResults {
	// Build a set of all property paths present across all assets.
	presentFields := collectPresentFields(input.Snapshots)
	presentAssetTypes := collectPresentAssetTypes(input.Snapshots)
	discriminatorValues := collectDiscriminatorValues(input.Snapshots)

	var results []ControlResult
	for i := range input.Controls {
		ctl := &input.Controls[i]
		result := classifyControl(ctl, presentFields, presentAssetTypes, discriminatorValues)
		results = append(results, result)
	}

	slices.SortFunc(results, func(a, b ControlResult) int { return cmp.Compare(a.ControlID, b.ControlID) })
	return results
}

// collectPresentFields walks all assets in all snapshots and returns
// the set of property field paths that exist.
func collectPresentFields(snapshots []asset.Snapshot) map[string]struct{} {
	fields := make(map[string]struct{})
	for _, snap := range snapshots {
		for _, a := range snap.Assets {
			walkProperties("properties", a.Properties, fields)
		}
	}
	return fields
}

// collectPresentAssetTypes walks all assets in all snapshots and returns
// the set of asset types that exist.
func collectPresentAssetTypes(snapshots []asset.Snapshot) map[string]struct{} {
	types := make(map[string]struct{})
	for _, snap := range snapshots {
		for _, a := range snap.Assets {
			types[string(a.Type)] = struct{}{}
		}
	}
	return types
}

// collectDiscriminatorValues walks all assets and collects the string
// values of properties.<domain>.kind fields. The returned map is keyed
// by the full field path (e.g. "properties.streaming.kind") and maps to
// the set of observed values (e.g. {"msk_cluster", "msk_serverless_cluster"}).
func collectDiscriminatorValues(snapshots []asset.Snapshot) map[string]sets.Set[string] {
	values := make(map[string]sets.Set[string])
	for _, snap := range snapshots {
		for i := range snap.Assets {
			collectAssetDiscriminators(&snap.Assets[i], values)
		}
	}
	return values
}

func collectAssetDiscriminators(a *asset.Asset, values map[string]sets.Set[string]) {
	if a.Properties == nil {
		return
	}
	for domain, v := range a.Properties {
		domainMap, ok := v.(map[string]any)
		if !ok {
			continue
		}
		kind, ok := domainMap["kind"].(string)
		if !ok {
			continue
		}
		path := "properties." + domain + ".kind"
		s, ok := values[path]
		if !ok {
			s = sets.New[string]()
			values[path] = s
		}
		s.Add(kind)
	}
}

// walkProperties recursively walks a nested map and collects all leaf paths.
func walkProperties(prefix string, m map[string]any, out map[string]struct{}) {
	for k, v := range m {
		path := prefix + "." + k
		out[path] = struct{}{}
		if nested, ok := v.(map[string]any); ok {
			walkProperties(path, nested, out)
		} else if slice, ok := v.([]any); ok {
			for _, item := range slice {
				if itemMap, ok := item.(map[string]any); ok {
					walkProperties(path, itemMap, out)
				}
			}
		}
	}
}

// canCheckAssetPresence reports whether observed asset types are available
// and the control defines specific applicable asset types to evaluate against them.
func canCheckAssetPresence(ctl *policy.ControlDefinition, presentAssetTypes map[string]struct{}) bool {
	return presentAssetTypes != nil && ctl.HasApplicableAssetTypes()
}

// classifyControl determines coverage classification for a single control.
func classifyControl(ctl *policy.ControlDefinition, presentFields map[string]struct{}, presentAssetTypes map[string]struct{}, discriminatorValues map[string]sets.Set[string]) ControlResult {
	result := ControlResult{
		ControlID: ctl.ID,
		Severity:  ctl.Severity,
	}

	if missingType, missing := lacksObservedAssetType(ctl, presentAssetTypes); missing {
		result.Classification = NoAssets
		result.AssetType = missingType
		return result
	}

	// A kind-gate in a top-level "all" block (e.g. streaming.kind == msk_cluster)
	// means the control only applies to assets with that specific subtype.
	// If no observed discriminator value matches the gate, this control
	// cannot fire — classify as NotApplicable. This covers both cases:
	// the field is present with a different value (serverless vs provisioned)
	// and the field is entirely absent (no asset populates that domain).
	if gate := findKindGate(&ctl.UnsafePredicate); gate != nil {
		observed := discriminatorValues[gate.field]
		if observed == nil || !observed.Contains(gate.value) {
			result.Classification = NotApplicable
			return result
		}
	}

	pred := &ctl.UnsafePredicate
	if len(pred.Any) == 0 && len(pred.All) == 0 {
		// Evaluable = required fields are present. Does NOT assert values
		// are correct — value correctness is the evaluation engine's job.
		result.Classification = Evaluable
		return result
	}

	// Extract all field references from the predicate.
	refs := extractFieldRefs(pred)
	if len(refs) == 0 {
		result.Classification = Evaluable
		return result
	}

	// Check which fields are missing.
	var missing MissingFields
	var silentRiskFields []string
	for _, ref := range refs {
		if !fieldPresent(ref.path, presentFields) {
			missing = append(missing, FieldPath(ref.path))
			if ref.silentRisk {
				silentRiskFields = append(silentRiskFields, ref.path)
			}
		}
	}

	if len(missing) == 0 {
		result.Classification = Evaluable
		return result
	}

	result.MissingFields = missing
	if len(silentRiskFields) > 0 {
		result.Classification = SilentRisk
		result.Risk = "predicate checks absent field without has() guard — may produce false PASS"
	} else {
		result.Classification = Incomplete
	}

	return result
}

func lacksObservedAssetType(ctl *policy.ControlDefinition, presentAssetTypes map[string]struct{}) (kernel.AssetType, bool) {
	if !canCheckAssetPresence(ctl, presentAssetTypes) {
		return "", false
	}
	for _, at := range ctl.ApplicableAssetTypes {
		if _, ok := presentAssetTypes[string(at)]; ok {
			return "", false
		}
	}
	return ctl.ApplicableAssetTypes[0], true
}

// ReadFields returns the property paths ctl's unsafe predicate reads,
// deduplicated, in predicate order.
func ReadFields(ctl *policy.ControlDefinition) []string {
	refs := extractFieldRefs(&ctl.UnsafePredicate)
	out := make([]string, len(refs))
	for i, r := range refs {
		out[i] = r.path
	}
	return out
}

// fieldRef is a field reference extracted from a predicate.
type fieldRef struct {
	path       string
	silentRisk bool // true if missing field could cause false PASS
}

// extractFieldRefs walks a predicate tree and returns all field references.
func extractFieldRefs(pred *policy.UnsafePredicate) []fieldRef {
	var refs []fieldRef
	for i := range pred.Any {
		refs = collectRuleRefs(&pred.Any[i], refs)
	}
	for i := range pred.All {
		refs = collectRuleRefs(&pred.All[i], refs)
	}

	// Deduplicate by path.
	seen := sets.New[string]()
	var deduped []fieldRef
	for _, r := range refs {
		if !seen.Contains(r.path) {
			seen.Add(r.path)
			deduped = append(deduped, r)
		}
	}
	return deduped
}

func collectRuleRefs(rule *policy.PredicateRule, refs []fieldRef) []fieldRef {
	for i := range rule.Any {
		refs = collectRuleRefs(&rule.Any[i], refs)
	}
	for i := range rule.All {
		refs = collectRuleRefs(&rule.All[i], refs)
	}

	// any_match / any_identity_match nest a sub-predicate in Value.
	// Without recursing into it, fields inside the nested predicate
	// are invisible to coverage analysis.
	if rule.Op == predicate.OpAnyMatch || rule.Op == predicate.OpAnyIdentityMatch {
		parent := rule.Field.String()
		if parent == "" && rule.Op == predicate.OpAnyIdentityMatch {
			parent = "identities"
		}
		if parent != "" {
			refs = append(refs, fieldRef{path: parent, silentRisk: true})
			refs = collectNestedValueRefs(parent, rule.Value.Raw(), refs)
		}
		return refs
	}

	// Cross-field operators compare rule.Field against a second field
	// whose path is in rule.Value. When value_from_param is set the
	// comparison target is a parameter, not a field — skip extraction.
	if isCrossFieldOp(rule.Op) && rule.ValueFromParam == "" {
		if other, ok := rule.Value.Raw().(string); ok && other != "" {
			refs = append(refs, fieldRef{path: other, silentRisk: true})
		}
	}

	if rule.Field.IsZero() {
		return refs
	}

	path := rule.Field.String()
	// A field is silent-risk if the operator is eq/ne/gt/lt/etc.
	// (value comparison on potentially absent field).
	// The "missing" and "present" operators are explicit checks
	// — they handle absence correctly and are not silent-risk.
	silentRisk := rule.Op != predicate.OpMissing && rule.Op != predicate.OpPresent

	return append(refs, fieldRef{path: path, silentRisk: silentRisk})
}

// collectNestedValueRefs extracts field references from an any_match
// nested predicate value. Handles both typed (*UnsafePredicate) from
// tests and raw (map[string]any) from YAML loading.
func collectNestedValueRefs(parentPath string, val any, refs []fieldRef) []fieldRef {
	switch v := val.(type) {
	case *policy.UnsafePredicate:
		if v != nil {
			refs = collectNestedPredRefs(parentPath, v, refs)
		}
	case policy.UnsafePredicate:
		refs = collectNestedPredRefs(parentPath, &v, refs)
	case map[string]any:
		refs = collectNestedMapRefs(parentPath, v, refs)
	}
	return refs
}

func collectNestedPredRefs(parentPath string, pred *policy.UnsafePredicate, refs []fieldRef) []fieldRef {
	for i := range pred.Any {
		refs = collectNestedRuleRef(parentPath, &pred.Any[i], refs)
	}
	for i := range pred.All {
		refs = collectNestedRuleRef(parentPath, &pred.All[i], refs)
	}
	return refs
}

func collectNestedRuleRef(parentPath string, rule *policy.PredicateRule, refs []fieldRef) []fieldRef {
	for i := range rule.Any {
		refs = collectNestedRuleRef(parentPath, &rule.Any[i], refs)
	}
	for i := range rule.All {
		refs = collectNestedRuleRef(parentPath, &rule.All[i], refs)
	}
	if rule.Field.IsZero() {
		return refs
	}
	path := parentPath + "." + rule.Field.String()
	silentRisk := rule.Op != predicate.OpMissing && rule.Op != predicate.OpPresent
	return append(refs, fieldRef{path: path, silentRisk: silentRisk})
}

// collectNestedMapRefs walks a raw map[string]any nested predicate
// (the shape YAML produces before typed parsing).
func collectNestedMapRefs(parentPath string, m map[string]any, refs []fieldRef) []fieldRef {
	for _, key := range [2]string{"any", "all"} {
		list, ok := m[key]
		if !ok {
			continue
		}
		items, ok := list.([]any)
		if !ok {
			continue
		}
		for _, item := range items {
			ruleMap, ok := item.(map[string]any)
			if !ok {
				continue
			}
			refs = collectNestedMapRefs(parentPath, ruleMap, refs)
		}
	}
	fieldStr, _ := m["field"].(string)
	if fieldStr == "" {
		return refs
	}
	path := parentPath + "." + fieldStr
	op, _ := m["op"].(string)
	silentRisk := op != "missing" && op != "present"
	return append(refs, fieldRef{path: path, silentRisk: silentRisk})
}

type kindGate struct {
	field string // e.g. "properties.streaming.kind"
	value string // e.g. "msk_cluster"
}

// findKindGate looks for a top-level "all" clause that gates on a
// properties.<domain>.kind field with op eq. Returns nil if no such
// clause exists.
func findKindGate(pred *policy.UnsafePredicate) *kindGate {
	for i := range pred.All {
		rule := &pred.All[i]
		if rule.Op != predicate.OpEq || rule.Field.IsZero() {
			continue
		}
		path := rule.Field.String()
		if !strings.HasPrefix(path, "properties.") || !strings.HasSuffix(path, ".kind") {
			continue
		}
		// Must be exactly properties.<domain>.kind (3 segments).
		if strings.Count(path, ".") != 2 {
			continue
		}
		val, ok := rule.Value.Raw().(string)
		if !ok || val == "" {
			continue
		}
		return &kindGate{field: path, value: val}
	}
	return nil
}

func isCrossFieldOp(op predicate.Operator) bool {
	switch op {
	case predicate.OpNotSubsetOfField, predicate.OpNeqField,
		predicate.OpNotInField, predicate.OpAnyInField:
		return true
	}
	return false
}

// fieldPresent checks if a field path exists in the collected fields.
// collectPresentFields records every key at every nesting level, so a field
// is present only if its exact path was collected. A scalar value at a parent
// path (e.g. "properties.encryption") must NOT satisfy presence of a deeper
// child path (e.g. "properties.encryption.enabled") — that leaf was never
// collected and the deeper field is genuinely missing.
func fieldPresent(path string, fields map[string]struct{}) bool {
	_, ok := fields[path]
	return ok
}
