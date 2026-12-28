package cliflags

import (
	"strings"
	"testing"
	"time"
)

func TestParseRFC3339_Valid(t *testing.T) {
	got, err := ParseRFC3339("2026-01-15T00:00:00Z", "--eval-time")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := time.Date(2026, 1, 15, 0, 0, 0, 0, time.UTC)
	if !got.Equal(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestParseRFC3339_ValidWithOffset(t *testing.T) {
	got, err := ParseRFC3339("2026-01-15T12:00:00+05:00", "--eval-time")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// Should be converted to UTC
	if got.Location().String() != "UTC" {
		t.Fatalf("expected UTC, got %s", got.Location())
	}
}

func TestParseRFC3339_Invalid(t *testing.T) {
	_, err := ParseRFC3339("bad-time", "--eval-time")
	if err == nil {
		t.Fatal("expected error for invalid time")
	}
	if !strings.Contains(err.Error(), "--eval-time") {
		t.Fatalf("error should mention --eval-time, got: %v", err)
	}
	if !strings.Contains(err.Error(), "bad-time") {
		t.Fatalf("error should contain the invalid value, got: %v", err)
	}
}

func TestGlobalFlags_GetSanitizer(t *testing.T) {
	gf := GlobalFlags{Sanitize: true}
	s := gf.GetSanitizer()
	if s == nil {
		t.Fatal("expected non-nil sanitizer")
	}
}

func TestGlobalFlags_GetSanitizer_Default(t *testing.T) {
	gf := GlobalFlags{}
	s := gf.GetSanitizer()
	if s == nil {
		t.Fatal("expected non-nil sanitizer")
	}
}

func TestGetGlobalFlags_NilCmd(t *testing.T) {
	gf := GetGlobalFlags(nil)
	if gf.Quiet || gf.Sanitize {
		t.Fatalf("expected all-false flags for nil cmd, got: %+v", gf)
	}
}

func TestFormatsTextJSON(t *testing.T) {
	if len(FormatsTextJSON) != 2 {
		t.Fatalf("FormatsTextJSON len = %d, want 2", len(FormatsTextJSON))
	}
}

func TestFormatsTextJSONSARIF(t *testing.T) {
	if len(FormatsTextJSONSARIF) != 3 {
		t.Fatalf("FormatsTextJSONSARIF len = %d, want 3", len(FormatsTextJSONSARIF))
	}
}

func TestFormatsMarkdownJSON(t *testing.T) {
	if len(FormatsMarkdownJSON) != 2 {
		t.Fatalf("FormatsMarkdownJSON len = %d, want 2", len(FormatsMarkdownJSON))
	}
}
