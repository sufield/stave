package kernel

import (
	"fmt"
	"reflect"
	"regexp"
	"strings"
)

// SanitizeValue routes an observed value through
// the per-field Sanitizer based on its concrete type. The policy is
// type-discriminated so primitive values reach downstream consumers
// (AI prompts, ticketing systems, audit consumers) intact:
//
//   - bool, nil and numbers — pass through unchanged, except a 12-digit
//     number: that is an account ID collected as a number.
//   - string — routed through s.Value(). Strings may carry ARNs,
//     account IDs, principal names, or other identifiers; the
//     existing per-field opt-in Sanitizer applies.
//   - []string, []any — element-wise sanitization with the same rules.
//   - map[string]any — recursive over values; keys via SanitizeKey.
//   - any other type — falls back to Redacted as a conservative
//     default. Better to over-redact an unknown shape than to leak it.
//
// UnsafeValue is intentionally not sanitized: DeriveChanges depends
// on its original primitive value to detect boolean inversions.
func SanitizeValue(v any, s Sanitizer) any {
	switch t := v.(type) {
	case nil:
		return nil
	case bool:
		return v
	case int, int64, float64, uint, uint32, uint64:
		if digits := accountIDDigits(t); digits != "" {
			return s.Value(digits)
		}
		return v
	case string:
		return s.Value(t)
	case []string:
		return SanitizeStrings(t, s)
	case []any:
		out := make([]any, len(t))
		for i, e := range t {
			out[i] = SanitizeValue(e, s)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, e := range t {
			out[SanitizeKey(k, s)] = SanitizeValue(e, s)
		}
		return out
	default:
		// A *named* string type (e.g. kernel.AssetType) reaches the default
		// because the `case string` above matches only the unnamed `string`.
		// Treat any string-KIND value as a string so the result is
		// deterministic regardless of whether ActualValue came straight from
		// the engine (carrying its named type) or round-tripped through the
		// content-addressed assessment cache, which JSON-decodes it back to a
		// plain `string` and erases the named type. Without this, a cache HIT
		// and a cache MISS produced different output for the same value — and
		// a non-sensitive category such as an asset type was needlessly
		// redacted to [SANITIZED] on the (uncached) miss path while a cache
		// hit showed it raw. Routing through s.Value() keeps the per-field
		// identifier sanitizer in effect for named-string identifiers.
		if rv := reflect.ValueOf(v); rv.Kind() == reflect.String {
			return s.Value(rv.String())
		}
		return Redacted
	}
}

// accountIDDigits returns the digits of a number that has the shape of an AWS
// account ID, or "". %.0f because a decoded JSON number is a float64, which
// prints as 1.23456789012e+11.
func accountIDDigits(n any) string {
	rv := reflect.ValueOf(n)
	digits := fmt.Sprint(n)
	if rv.Kind() == reflect.Float64 {
		digits = fmt.Sprintf("%.0f", rv.Float())
	}
	if len(digits) != 12 || strings.HasPrefix(digits, "-") {
		return ""
	}
	return digits
}

// fieldNameRe matches a key that reads as a field name (public_read,
// Statement), as opposed to a name or ARN used as a key.
var fieldNameRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// SanitizeKey masks a map key unless it reads as a field name, so that a
// value stays readable while an ARN or name used as a key does not leak. A
// one-word name ("mybucket") reads as one too: IsName tells them apart.
func SanitizeKey(key string, s Sanitizer) string {
	if fieldNameRe.MatchString(key) && !s.IsName(key) {
		return key
	}
	return s.Value(key)
}

// SanitizePropertyPath masks a dotted path from its first segment that is not
// a field name. A path found by comparing snapshots contains the map keys.
func SanitizePropertyPath(path string, s Sanitizer) string {
	segments := strings.Split(path, ".")
	for i := range segments {
		if !fieldNameRe.MatchString(segments[i]) || startsWithName(segments[i:], s) {
			return strings.Join(append(segments[:i:i], s.Value(strings.Join(segments[i:], "."))), ".")
		}
	}
	return path
}

// startsWithName reports whether the first segments form an asset's name,
// which can contain dots ("my.bucket").
func startsWithName(segments []string, s Sanitizer) bool {
	for n := range segments {
		if s.IsName(strings.Join(segments[:n+1], ".")) {
			return true
		}
	}
	return false
}

// SanitizeStrings clones and replaces every element using the provided
// sanitizer. Preserves the nil vs empty-slice distinction: nil
// input returns nil, an empty (but non-nil) input returns the same
// empty slice. JSON encoders emit `null` for nil and `[]` for
// empty; the earlier shape always returned `[]T{}`, so a Finding
// whose source slice was deliberately nil silently rendered as `[]`
// instead of `null` and downstream consumers couldn't tell whether
// the field was unset versus empty.
func SanitizeStrings[T ~string](items []T, s ValueSanitizer) []T {
	if items == nil {
		return nil
	}
	if len(items) == 0 {
		return items
	}
	out := make([]T, len(items))
	for i := range items {
		out[i] = T(s.Value(string(items[i])))
	}
	return out
}
