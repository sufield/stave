package stave

import (
	policy "github.com/sufield/stave/internal/core/controldef"
)

// ControlDefinition is one control from a catalog: its ID, metadata and
// unsafe predicate.
type ControlDefinition = policy.ControlDefinition

// UnsafePredicate is a control's predicate: rules combined with any/all.
type UnsafePredicate = policy.UnsafePredicate

// PredicateRule is one rule of an unsafe predicate: a field check, or a
// nested any/all group.
type PredicateRule = policy.PredicateRule

// BuiltinControls returns every control in the catalog embedded in the
// binary, with predicate aliases resolved.
func BuiltinControls() ([]ControlDefinition, error) {
	return builtinControls()
}
