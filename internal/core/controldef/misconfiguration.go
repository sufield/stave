package controldef

import (
	"fmt"
	"strings"

	"github.com/sufield/stave/internal/core/predicate"
)

// propertiesPathPrefix is the internal namespace for asset-specific data.
const propertiesPathPrefix = "properties."

// Category identifies the architectural layer of a security violation.
type Category int

// Security violation category constants.
const (
	CategoryUnknown Category = iota
	// CategoryIdentity represents violations in IAM, RBAC, or Principal-based policies.
	CategoryIdentity
	// CategoryResource represents violations in Resource-based policies (e.g., Bucket Policies).
	CategoryResource
)

const (
	suffixIdentity = "_via_identity"
	suffixResource = "_via_resource"
)

// classifyProperty derives the security category from the property path suffix.
func classifyProperty(path string) Category {
	switch {
	case strings.Contains(path, suffixIdentity):
		return CategoryIdentity
	case strings.Contains(path, suffixResource):
		return CategoryResource
	default:
		return CategoryUnknown
	}
}

// Misconfiguration provides the "Logic Proof" for a security violation.
// It captures the specific field, the observed state, and the failed logic gate.
type Misconfiguration struct {
	// Property is the field path (e.g., "properties.public_access_block.block_public_acls").
	Property predicate.FieldPath `json:"property"`

	// ActualValue is the state observed during evaluation. nil with
	// FieldAbsent=true signals "field not present in the asset
	// properties"; nil with FieldAbsent=false signals "field present
	// with a literal nil value" (a meaningfully different evidence
	// state).
	ActualValue any `json:"actual_value"`

	// FieldAbsent is true when the predicate's field was not found
	// in the asset properties at evaluation time. Renderers use this
	// to distinguish "<absent>" from "(null)" so operators can tell
	// "field never set" from "field cleared to nil".
	FieldAbsent bool `json:"field_absent,omitempty"`

	// Operator is the failed logic gate (e.g., "eq", "missing").
	Operator predicate.Operator `json:"operator"`

	// UnsafeValue is the threshold or value defined in the policy.
	UnsafeValue any `json:"unsafe_value,omitempty"`

	// Category identifies if the proof is identity or resource bound.
	Category Category `json:"-"`

	// DisjunctionID groups clauses from the same `any` (OR) block.
	// Zero means the clause is in an `all` (AND) context. Non-zero
	// means it shares a disjunction group with other clauses that
	// have the same ID — only ONE branch needs to match.
	DisjunctionID int `json:"-"`

	// Branches marks the branches of that any block the clause belongs
	// to, one bit per branch. A branch is an all group (or a single
	// rule); the block is confirmed only when every clause of one branch
	// confirms. Zero means the clause is its own branch.
	Branches uint64 `json:"-"`
}

// DisplayProperty strips the internal "properties." prefix for human-friendly reporting.
func (m Misconfiguration) DisplayProperty() string {
	return m.Property.TrimPrefix(propertiesPathPrefix)
}

// IsMissing reports whether the violation was caused by the absence of a required field.
func (m Misconfiguration) IsMissing() bool {
	return m.Operator == predicate.OpMissing || m.ActualValue == nil
}

// IsInDisjunction reports whether this misconfiguration belongs to an `any` (OR) disjunction block.
func (m Misconfiguration) IsInDisjunction() bool {
	return m.DisjunctionID > 0
}

// ConfirmsDisjunction reports whether this misconfiguration belongs to an `any` (OR)
// disjunction block and has confirmed evidence (present field or op=missing check).
//
// Evidence is recorded for every branch, matched or not, so a present
// field confirms only when its observed value meets the branch's
// condition: a safe sibling must not turn a missing field into a
// confirmed finding.
func (m Misconfiguration) ConfirmsDisjunction() bool {
	if !m.IsInDisjunction() {
		return false
	}
	if m.Operator == predicate.OpMissing {
		return true
	}
	return !m.FieldAbsent && m.presentBranchHolds()
}

// presentBranchHolds reports whether the observed value meets the
// branch's condition. Operators it cannot judge here count as holding.
func (m Misconfiguration) presentBranchHolds() bool {
	switch m.Operator {
	case predicate.OpEq:
		return scalarEqual(m.ActualValue, m.UnsafeValue)
	case predicate.OpNe:
		return !scalarEqual(m.ActualValue, m.UnsafeValue)
	case predicate.OpGt, predicate.OpLt, predicate.OpGte, predicate.OpLte:
		a, aok := toFloat(m.ActualValue)
		b, bok := toFloat(m.UnsafeValue)
		if !aok || !bok {
			return false
		}
		switch m.Operator {
		case predicate.OpGt:
			return a > b
		case predicate.OpLt:
			return a < b
		case predicate.OpGte:
			return a >= b
		default:
			return a <= b
		}
	case predicate.OpIn:
		list, ok := m.UnsafeValue.([]any)
		if !ok {
			return true
		}
		for _, v := range list {
			if scalarEqual(m.ActualValue, v) {
				return true
			}
		}
		return false
	}
	return true
}

// scalarEqual compares JSON and YAML scalars: numbers by value, and an
// upper-case expected string (an enum constant) case-insensitively, as
// the compiled predicate does.
func scalarEqual(actual, expected any) bool {
	if a, ok := toFloat(actual); ok {
		b, ok := toFloat(expected)
		return ok && a == b
	}
	if a, ok := actual.(string); ok {
		b, ok := expected.(string)
		if !ok {
			return false
		}
		if b != "" && b == strings.ToUpper(b) {
			return strings.EqualFold(a, b)
		}
		return a == b
	}
	return fmt.Sprint(actual) == fmt.Sprint(expected)
}

func toFloat(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, true
	case float32:
		return float64(n), true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case uint64:
		return float64(n), true
	}
	return 0, false
}

// ConfirmedDisjunctions returns the any blocks that have a confirmed
// branch: one whose every clause confirms (ConfirmsDisjunction). A single
// clause that holds, such as a kind shared by all branches, confirms
// nothing on its own.
func ConfirmedDisjunctions(ms []Misconfiguration) map[int]bool {
	type key struct {
		group  int
		branch uint64
	}
	ok := map[key]bool{}
	for i, m := range ms {
		if !m.IsInDisjunction() {
			continue
		}
		if m.Branches == 0 { // its own branch
			ok[key{m.DisjunctionID, 1<<63 | uint64(i)}] = m.ConfirmsDisjunction()
			continue
		}
		for b := uint64(1); b != 0; b <<= 1 {
			if m.Branches&b == 0 {
				continue
			}
			k := key{m.DisjunctionID, b}
			prev, seen := ok[k]
			ok[k] = (!seen || prev) && m.ConfirmsDisjunction()
		}
	}
	confirmed := map[int]bool{}
	for k, v := range ok {
		if v {
			confirmed[k.group] = true
		}
	}
	return confirmed
}

// IsDisjunctionConfirmed reports whether this misconfiguration belongs to an `any` (OR)
// disjunction block that is marked as confirmed in the supplied lookup map.
func (m Misconfiguration) IsDisjunctionConfirmed(confirmed map[int]bool) bool {
	return m.IsInDisjunction() && confirmed[m.DisjunctionID]
}

// String returns a human-readable explanation of the violation.
func (m Misconfiguration) String() string {
	path := m.DisplayProperty()

	if m.IsMissing() {
		return fmt.Sprintf("property %q is missing", path)
	}

	switch m.Operator {
	case predicate.OpEq:
		return fmt.Sprintf("property %q has unsafe value: %v", path, m.ActualValue)

	case predicate.OpNe:
		return fmt.Sprintf("property %q value %v is unsafe", path, m.ActualValue)

	case predicate.OpContains:
		return fmt.Sprintf("property %q contains unsafe element: %v", path, m.ActualValue)

	case predicate.OpIn:
		return fmt.Sprintf("property %q value %v is within unsafe set %v", path, m.ActualValue, m.UnsafeValue)

	case predicate.OpAnyMatch:
		return fmt.Sprintf("one or more items in %q matched unsafe criteria", path)

	default:
		// Fallback for less common or custom operators.
		return fmt.Sprintf("property %q (value: %v) failed %s check", path, m.ActualValue, m.Operator)
	}
}
