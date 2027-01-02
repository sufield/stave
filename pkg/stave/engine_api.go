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
type Asset = asset.Asset

// CloudIdentity is an identity (user, role, service) in a snapshot.
type CloudIdentity = asset.CloudIdentity

// ChainDefinition is a compound chain: member controls that together
// form an attack path.
type ChainDefinition = policy.ChainDefinition

// Operand is the value side of a predicate rule.
type Operand = policy.Operand

// FieldPath is a dotted observation field path, e.g.
// "properties.storage.access.public_read".
type FieldPath = predicate.FieldPath

// Predicate operators.
const (
	OpEq               = predicate.OpEq
	OpNe               = predicate.OpNe
	OpGt               = predicate.OpGt
	OpLt               = predicate.OpLt
	OpGte              = predicate.OpGte
	OpLte              = predicate.OpLte
	OpMissing          = predicate.OpMissing
	OpPresent          = predicate.OpPresent
	OpIn               = predicate.OpIn
	OpListEmpty        = predicate.OpListEmpty
	OpNotSubsetOfField = predicate.OpNotSubsetOfField
	OpNeqField         = predicate.OpNeqField
	OpNotInField       = predicate.OpNotInField
	OpContains         = predicate.OpContains
	OpAnyMatch         = predicate.OpAnyMatch
	OpAnyInField       = predicate.OpAnyInField
)

// CompiledPredicate is an unsafe predicate compiled to CEL.
type CompiledPredicate = cel.CompiledPredicate
