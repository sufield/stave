package predicate

import (
	"errors"
	"testing"
)

// "s3.public_read" is equally close to two aliases. The suggestion used
// to depend on map iteration order, so the same typo got a different
// "did you mean" across runs. It must be the same every time.
func TestResolve_SuggestionIsDeterministic(t *testing.T) {
	first := ""
	for i := range 200 {
		_, err := Resolve("s3.public_read")
		var unknownErr *UnknownAliasError
		if !errors.As(err, &unknownErr) {
			t.Fatalf("expected *UnknownAliasError, got %v", err)
		}
		if i == 0 {
			first = unknownErr.Suggestion
			continue
		}
		if unknownErr.Suggestion != first {
			t.Fatalf("suggestion changed between calls: %q then %q", first, unknownErr.Suggestion)
		}
	}
	if first == "" {
		t.Fatal("expected a suggestion for s3.public_read")
	}
}
