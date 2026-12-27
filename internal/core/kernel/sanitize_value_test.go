package kernel

import (
	"reflect"
	"testing"
)

// stubSanitizer routes every string through the same prefix transform
// so tests can assert that strings actually flowed through s.Value().
type stubSanitizer struct{}

func (stubSanitizer) ID(id string) string   { return "ID:" + id }
func (stubSanitizer) Path(p string) string  { return "PATH:" + p }
func (stubSanitizer) Value(v string) string { return "VAL:" + v }
func (stubSanitizer) IsName(v string) bool  { return v == "mybucket" || v == "my.bucket" }

func TestSanitizeValue_BooleanPreserved(t *testing.T) {
	for _, b := range []bool{true, false} {
		got := SanitizeValue(b, stubSanitizer{})
		if got != b {
			t.Errorf("SanitizeValue(%v) = %v, want %v (boolean preserved)", b, got, b)
		}
	}
}

func TestSanitizeValue_NumericPreserved(t *testing.T) {
	cases := []any{42, int64(7), 3.14}
	for _, v := range cases {
		got := SanitizeValue(v, stubSanitizer{})
		if got != v {
			t.Errorf("SanitizeValue(%v) = %v, want %v (numeric preserved)", v, got, v)
		}
	}
}

func TestSanitizeValue_NilPreserved(t *testing.T) {
	got := SanitizeValue(nil, stubSanitizer{})
	if got != nil {
		t.Errorf("SanitizeValue(nil) = %v, want nil", got)
	}
}

func TestSanitizeValue_StringRoutedThroughSanitizer(t *testing.T) {
	got := SanitizeValue("my-bucket-arn", stubSanitizer{})
	want := "VAL:my-bucket-arn"
	if got != want {
		t.Errorf("SanitizeValue(string) = %v, want %v (must route through s.Value)", got, want)
	}
}

func TestSanitizeValue_StringSliceElementWise(t *testing.T) {
	got := SanitizeValue([]string{"a", "b"}, stubSanitizer{})
	want := []string{"VAL:a", "VAL:b"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("SanitizeValue([]string) = %v, want %v", got, want)
	}
}

func TestSanitizeValue_AnySliceMixedTypes(t *testing.T) {
	got := SanitizeValue([]any{"a", true, 42, nil}, stubSanitizer{})
	want := []any{"VAL:a", true, 42, nil}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("SanitizeValue([]any) = %v, want %v", got, want)
	}
}

func TestSanitizeValue_MapRecursive(t *testing.T) {
	got := SanitizeValue(map[string]any{"id": "x", "count": 3, "active": true}, stubSanitizer{})
	want := map[string]any{"id": "VAL:x", "count": 3, "active": true}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("SanitizeValue(map) = %v, want %v", got, want)
	}
}

func TestSanitizeValue_UnknownTypeFallsBackToRedacted(t *testing.T) {
	type customStruct struct{ X int }
	got := SanitizeValue(customStruct{X: 1}, stubSanitizer{})
	if got != Redacted {
		t.Errorf("SanitizeValue(custom struct) = %v, want %q (conservative fallback)", got, Redacted)
	}
}

// TestSanitizeValue_NamedStringRoutedLikePlainString pins the
// cache-determinism fix. Misconfiguration.ActualValue is `any`: a fresh
// evaluation carries a *named* string type (e.g. AssetType from the
// "asset type = X" predicate), but a value that round-trips through the
// content-addressed assessment cache is JSON-decoded back to a *plain*
// `string`. Before the fix the named type missed `case string` and fell to the
// conservative `default: Redacted` branch, so a cache MISS redacted a
// non-sensitive category to [SANITIZED] while a cache HIT showed it raw —
// non-deterministic, environment-dependent output. Both must now route through
// s.Value() identically.
func TestSanitizeValue_NamedStringRoutedLikePlainString(t *testing.T) {
	// AssetType is the concrete type that surfaced the bug.
	if got := SanitizeValue(AssetType("k8s_apiserver"), stubSanitizer{}); got != "VAL:k8s_apiserver" {
		t.Errorf("SanitizeValue(AssetType) = %v, want VAL:k8s_apiserver (named string must route through s.Value, not the Redacted default)", got)
	}
	// Any named string type behaves the same as the plain-string (cache-decoded) form.
	type customStr string
	if got := SanitizeValue(customStr("hello"), stubSanitizer{}); got != "VAL:hello" {
		t.Errorf("SanitizeValue(named string) = %v, want VAL:hello", got)
	}
}

func TestSanitizeValue_AccountIDAsNumberAndNameAsKey(t *testing.T) {
	in := map[string]any{"public_read": float64(123456789012), "arn:aws:iam::123456789012:root": 7, "mybucket": true}
	want := map[string]any{"public_read": "VAL:123456789012", "VAL:arn:aws:iam::123456789012:root": 7, "VAL:mybucket": true}
	if got := SanitizeValue(in, stubSanitizer{}); !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestSanitizePropertyPath(t *testing.T) {
	for in, want := range map[string]string{
		"properties.storage.access.public_read": "properties.storage.access.public_read",
		"properties.grants.my-bucket.read":      "properties.grants.VAL:my-bucket.read",
		"properties.grants.mybucket.read":       "properties.grants.VAL:mybucket.read",
		"properties.grants.my.bucket.read":      "properties.grants.VAL:my.bucket.read",
	} {
		if got := SanitizePropertyPath(in, stubSanitizer{}); got != want {
			t.Errorf("SanitizePropertyPath(%q) = %q, want %q", in, got, want)
		}
	}
}
