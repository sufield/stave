package collectorcontract

import (
	"fmt"
	"strings"

	"github.com/sufield/stave/internal/core/asset"
	policy "github.com/sufield/stave/internal/core/controldef"
)

// Status classifies the outcome of a single field check.
type Status int

const (
	StatusPass        Status = iota
	StatusNull               // field null/absent, null semantics = not_evaluated
	StatusMissing            // field the asset type declares, not collected
	StatusWrongType          // e.g. string "true" instead of bool true
	StatusNullNotSafe        // field null where it should be explicit (strict mode)
	StatusDisputed           // wrong type on a field whose contract type the catalog disputes
)

// FieldResult is the outcome of checking one contracted field on one asset.
type FieldResult struct {
	Field     string
	AssetID   string
	AssetType string
	Status    Status
	Detail    string
	FixHint   string
	Consumers []string
}

// Report aggregates contract validation results across all observations.
// Every checked field is counted in exactly one of Pass, Null, Missing,
// WrongType, Disputed and NotApplicable.
type Report struct {
	FieldsChecked int
	Pass          int
	Null          int
	Missing       int
	WrongType     int
	Disputed      int
	NotApplicable int

	Violations []FieldResult
}

// Lookups tells the check which fields an asset type has and which
// contract types are in dispute.
type Lookups struct {
	// Applies reports whether the asset type's schema declares the field.
	// Nil means every field applies.
	Applies func(assetType, field string) bool
	// Disputed reports whether the field's contract type disagrees with
	// how the catalog's controls compare it (CONTRACT_TYPE_CONFLICT).
	Disputed func(field string) bool
}

// HasViolations returns true if any field is missing or wrong-typed.
func (r *Report) HasViolations() bool {
	if r == nil {
		return false
	}
	return r.Missing > 0 || r.WrongType > 0
}

// HasWarnings returns true if any field was null (not evaluated).
func (r *Report) HasWarnings() bool {
	if r == nil {
		return false
	}
	return r.Null > 0
}

// ViolationCount returns the total number of hard violations.
func (r *Report) ViolationCount() int {
	if r == nil {
		return 0
	}
	return r.Missing + r.WrongType
}

// CoveragePercent returns the percentage of applicable fields that passed.
func (r *Report) CoveragePercent() int {
	if r == nil {
		return 0
	}
	applicable := r.FieldsChecked - r.NotApplicable
	if applicable == 0 {
		return 0
	}
	return r.Pass * 100 / applicable
}

// ValidateSnapshots checks every contracted field on every asset. A field
// applies to an asset when its type's schema declares it (lk.Applies);
// the rest are counted as not applicable.
func ValidateSnapshots(snapshots []asset.Snapshot, contract *Contract, lk Lookups) *Report {
	idx := contract.FieldIndex()
	r := &Report{}

	for _, snap := range snapshots {
		for _, a := range snap.Assets {
			checkAsset(a, idx, lk, r)
		}
	}

	return r
}

// lookup reads a contract field: a flat key first, then the dotted path.
func lookup(props map[string]any, field string) (any, bool) {
	if v, ok := props[field]; ok {
		return v, true
	}
	return policy.LookupProperty(props, field)
}

func checkAsset(a asset.Asset, idx map[string]*Entry, lk Lookups, r *Report) {
	for field, entry := range idx {
		r.FieldsChecked++
		if lk.Applies != nil && !lk.Applies(string(a.Type), field) {
			r.NotApplicable++
			continue
		}
		result := FieldResult{
			Field:     field,
			AssetID:   string(a.ID),
			AssetType: string(a.Type),
			Consumers: entry.Consumers,
		}

		val, exists := lookup(a.Properties, field)
		switch {
		case !exists:
			r.Missing++
			result.Status, result.Detail, result.FixHint = StatusMissing, "field not collected", entry.Postcondition
		case val == nil:
			r.Null++
			result.Status, result.Detail, result.FixHint = StatusNull, "field is null (not_evaluated)", nullHint(entry)
		default:
			status, detail := checkType(entry.Type, val)
			if status == StatusPass {
				r.Pass++
				continue
			}
			if lk.Disputed != nil && lk.Disputed(field) {
				r.Disputed++
				result.Status, result.Detail = StatusDisputed, detail
				result.FixHint = fmt.Sprintf("the contract's %s type for this field is disputed by the catalog's controls; got %s", entry.Type, detail)
			} else {
				r.WrongType++
				result.Status, result.Detail = status, detail
				result.FixHint = fmt.Sprintf("emit %s, got %s. %s", entry.Type, detail, entry.Postcondition)
			}
		}
		r.Violations = append(r.Violations, result)
	}
}

// checkType reports whether val has the contract type typ. Types the
// contract does not name a JSON shape for pass.
func checkType(typ string, val any) (Status, string) {
	switch typ {
	case "boolean":
		return checkBoolean(val)
	case "string":
		if _, ok := val.(string); ok {
			return StatusPass, ""
		}
	case "integer", "number":
		switch val.(type) {
		case float64, float32, int, int64:
			return StatusPass, ""
		}
	case "list":
		if _, ok := val.([]any); ok {
			return StatusPass, ""
		}
	case "object":
		if _, ok := val.(map[string]any); ok {
			return StatusPass, ""
		}
	default:
		return StatusPass, ""
	}
	return StatusWrongType, fmt.Sprintf("%T %v", val, val)
}

func checkBoolean(val any) (Status, string) {
	switch v := val.(type) {
	case bool:
		return StatusPass, ""
	case string:
		return StatusWrongType, fmt.Sprintf("string %q", v)
	case float64:
		return StatusWrongType, fmt.Sprintf("number %v", v)
	case int:
		return StatusWrongType, fmt.Sprintf("number %d", v)
	default:
		return StatusWrongType, fmt.Sprintf("unexpected type %T", val)
	}
}

func nullHint(entry *Entry) string {
	if len(entry.Consumers) == 0 {
		return "field is null (not_evaluated). No controls currently consume this field."
	}
	return fmt.Sprintf(
		"field is null (not_evaluated). Controls %s will produce SILENT_RISK findings.",
		strings.Join(entry.Consumers, ", "),
	)
}
