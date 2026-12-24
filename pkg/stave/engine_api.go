package stave

import (
	"github.com/sufield/stave/internal/adapters/cel"
	"github.com/sufield/stave/internal/core/asset"
	policy "github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/internal/core/predicate"
)

// This file exposes the evaluation engine's building blocks to tools
// outside this module (differential testing, catalog maintenance). The
// shapes follow the engine and change with it.

// Asset is one resource in an observation snapshot.
// Callers: outside this repository, in semantic-diff.
type Asset = asset.Asset

// CloudIdentity is an identity (user, role, service) in a snapshot.
type CloudIdentity = asset.CloudIdentity

// ChainDefinition is a compound chain: member controls that together
// form an attack path.
// Callers: outside this repository, in semantic-diff.
type ChainDefinition = policy.ChainDefinition

// Operand is the value side of a predicate rule.
// Callers: outside this repository, in semantic-diff.
type Operand = policy.Operand

// FieldPath is a dotted observation field path, e.g.
// "properties.storage.access.public_read".
type FieldPath = predicate.FieldPath

// Predicate operators.
const (
	OpEq               = predicate.OpEq      // Callers: outside this repository, in semantic-diff.
	OpNe               = predicate.OpNe      // Callers: outside this repository, in semantic-diff.
	OpGt               = predicate.OpGt      // Callers: outside this repository, in semantic-diff.
	OpLt               = predicate.OpLt      // Callers: outside this repository, in semantic-diff.
	OpGte              = predicate.OpGte     // Callers: outside this repository, in semantic-diff.
	OpLte              = predicate.OpLte     // Callers: outside this repository, in semantic-diff.
	OpMissing          = predicate.OpMissing // Callers: outside this repository, in semantic-diff.
	OpPresent          = predicate.OpPresent // Callers: outside this repository, in semantic-diff.
	OpIn               = predicate.OpIn
	OpListEmpty        = predicate.OpListEmpty
	OpNotSubsetOfField = predicate.OpNotSubsetOfField
	OpNeqField         = predicate.OpNeqField
	OpNotInField       = predicate.OpNotInField
	OpContains         = predicate.OpContains
	OpAnyMatch         = predicate.OpAnyMatch         // Callers: outside this repository, in semantic-diff.
	OpAnyIdentityMatch = predicate.OpAnyIdentityMatch // Callers: outside this repository, in semantic-diff.
	OpAnyInField       = predicate.OpAnyInField
)

// CompiledPredicate is an unsafe predicate compiled to CEL.
// Callers: outside this repository, in semantic-diff.
type CompiledPredicate = cel.CompiledPredicate
