package stave_test

import (
	"testing"

	"github.com/sufield/stave/pkg/stave"
)

func TestBuiltinControls(t *testing.T) {
	controls, err := stave.BuiltinControls()
	if err != nil {
		t.Fatalf("BuiltinControls: %v", err)
	}
	if len(controls) < 1000 {
		t.Fatalf("got %d controls, want the full embedded catalog (over 1000)", len(controls))
	}
	var withRules int
	for _, c := range controls {
		if c.ID.String() == "" {
			t.Fatal("control with empty ID")
		}
		var rules []stave.PredicateRule = c.UnsafePredicate.All
		if len(rules) == 0 {
			rules = c.UnsafePredicate.Any
		}
		if len(rules) > 0 {
			withRules++
		}
	}
	if withRules == 0 {
		t.Fatal("no control has predicate rules; aliases were not resolved")
	}
}
