package stave

import (
	"context"
	"fmt"

	"github.com/sufield/stave/internal/adapters/cel"
	ctlloader "github.com/sufield/stave/internal/adapters/controls/yaml"
	builtinpredicate "github.com/sufield/stave/internal/adapters/predicate"
	"github.com/sufield/stave/internal/core/asset"
	policy "github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/internal/core/predicate"
	"github.com/sufield/stave/internal/core/smtlib"
)

// This file exposes the evaluation engine's building blocks to tools
// outside this module (differential testing, catalog maintenance). The
// shapes follow the engine and change with it.

// Asset is one resource in an observation snapshot.
// Used by: stave-utils.
type Asset = asset.Asset

// CloudIdentity is an identity (user, role, service) in a snapshot.
type CloudIdentity = asset.CloudIdentity

// ChainDefinition is a compound chain: member controls that together
// form an attack path.
// Used by: stave-utils.
type ChainDefinition = policy.ChainDefinition

// Operand is the value side of a predicate rule.
// Used by: stave-utils.
type Operand = policy.Operand

// FieldPath is a dotted observation field path, e.g.
// "properties.storage.access.public_read".
type FieldPath = predicate.FieldPath

// PredicateOperator is a predicate rule operator, e.g. "eq".
// Used by: stave-utils.
type PredicateOperator = predicate.Operator

// Predicate operators.
const (
	OpEq               = predicate.OpEq      // Used by: stave-utils.
	OpNe               = predicate.OpNe      // Used by: stave-utils.
	OpGt               = predicate.OpGt      // Used by: stave-utils.
	OpLt               = predicate.OpLt      // Used by: stave-utils.
	OpGte              = predicate.OpGte     // Used by: stave-utils.
	OpLte              = predicate.OpLte     // Used by: stave-utils.
	OpMissing          = predicate.OpMissing // Used by: stave-utils.
	OpPresent          = predicate.OpPresent // Used by: stave-utils.
	OpIn               = predicate.OpIn
	OpListEmpty        = predicate.OpListEmpty
	OpNotSubsetOfField = predicate.OpNotSubsetOfField
	OpNeqField         = predicate.OpNeqField
	OpNotInField       = predicate.OpNotInField
	OpContains         = predicate.OpContains
	OpAnyMatch         = predicate.OpAnyMatch         // Used by: stave-utils.
	OpAnyIdentityMatch = predicate.OpAnyIdentityMatch // Used by: stave-utils.
	OpAnyInField       = predicate.OpAnyInField
)

// NewFieldPath parses a dotted field path.
//
// Callers: outside this repository, in semantic-diff (tests).
// Used by: stave-utils.
func NewFieldPath(s string) FieldPath { return predicate.NewFieldPath(s) }

// BoolOperand returns a boolean predicate operand.
//
// Callers: outside this repository, in semantic-diff (tests).
// Used by: stave-utils.
func BoolOperand(v bool) Operand { return policy.Bool(v) }

// StringOperand returns a string predicate operand.
//
// Callers: outside this repository, in semantic-diff (tests).
// Used by: stave-utils.
func StringOperand(v string) Operand { return policy.Str(v) }

// CELCompiler compiles unsafe predicates to CEL programs.
// Used by: stave-utils.
type CELCompiler = cel.Compiler

// CompiledPredicate is an unsafe predicate compiled to CEL.
// Used by: stave-utils.
type CompiledPredicate = cel.CompiledPredicate

// NewCELCompiler returns the compiler the evaluation engine uses.
//
// Callers: outside this repository, in semantic-diff.
// Used by: stave-utils.
func NewCELCompiler() (*CELCompiler, error) {
	c, err := cel.NewCompiler()
	if err != nil {
		return nil, fmt.Errorf("create CEL compiler: %w", err)
	}
	return c, nil
}

// EvaluateCEL runs a compiled predicate against one asset, as the
// evaluation engine does. It reports whether the asset is unsafe.
//
// Callers: outside this repository, in semantic-diff.
// Used by: stave-utils.
func EvaluateCEL(cp CompiledPredicate, a Asset, identities []CloudIdentity, params map[string]any) (bool, error) {
	unsafe, err := cel.Evaluate(cp, a, identities, params)
	if err != nil {
		return false, fmt.Errorf("evaluate CEL predicate on asset %s: %w", a.ID, err)
	}
	return unsafe, nil
}

// LoadControlsFromDirs loads the control YAML files directly inside each
// directory, with predicate aliases resolved.
//
// Callers: outside this repository, in semantic-diff.
// Used by: stave-utils.
func LoadControlsFromDirs(ctx context.Context, dirs []string) ([]ControlDefinition, error) {
	loader := ctlloader.NewControlLoader(ctlloader.WithAliasResolver(builtinpredicate.ResolverFunc()))
	var all []ControlDefinition
	for _, dir := range dirs {
		controls, err := loader.LoadControls(ctx, dir)
		if err != nil {
			return nil, fmt.Errorf("load controls from %s: %w", dir, err)
		}
		all = append(all, controls...)
	}
	return all, nil
}

// SMTQuote returns s as an SMT-LIB string literal.
//
// Callers: outside this repository, in semantic-diff.
// Used by: stave-utils.
func SMTQuote(s string) string { return smtlib.Quote(s) }

// SMTSymbol returns name as a valid SMT-LIB symbol, quoting it when
// needed.
//
// Callers: outside this repository, in semantic-diff.
// Used by: stave-utils.
func SMTSymbol(name string) string { return smtlib.Symbol(name) }
