package stave

import (
	policy "github.com/sufield/stave/internal/core/controldef"
)

// ControlDefinition is one control from a catalog: its ID, metadata and
// unsafe predicate.
// Callers: outside this repository, in stave-author, compliance-diff, genassetschemas, proofclass, quarterly, semantic-diff, triage.
type ControlDefinition = policy.ControlDefinition

// UnsafePredicate is a control's predicate: rules combined with any/all.
// Callers: outside this repository, in genassetschemas, lean-celtype-bridge, proofclass, quarterly, semantic-diff, triage.
type UnsafePredicate = policy.UnsafePredicate

// PredicateRule is one rule of an unsafe predicate: a field check, or a
// nested any/all group.
// Callers: outside this repository, in genassetschemas, proofclass, quarterly, semantic-diff, triage.
type PredicateRule = policy.PredicateRule

// BuiltinControls returns every control in the catalog embedded in the
// binary, with predicate aliases resolved.
//
// Callers: outside this repository, in compliance-diff, genassetschemas, proofclass, quarterly, triage.
// Callers: outside this repository, in stave-author, compliance-diff, genassetschemas, proofclass, quarterly, triage.
func BuiltinControls() ([]ControlDefinition, error) {
	return builtinControls()
}
