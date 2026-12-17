package stave_test

import (
	"io/fs"
	"strings"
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

func TestBuiltinControlsFS(t *testing.T) {
	var yamls int
	err := fs.WalkDir(stave.BuiltinControlsFS(), ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && strings.HasSuffix(path, ".yaml") {
			yamls++
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk: %v", err)
	}
	if yamls < 1000 {
		t.Fatalf("got %d control files, want the full embedded catalog (over 1000)", yamls)
	}
}

func TestLoadCollectorContract(t *testing.T) {
	c, err := stave.LoadCollectorContract()
	if err != nil {
		t.Fatalf("LoadCollectorContract: %v", err)
	}
	if len(c.Entries) == 0 {
		t.Fatal("contract has no entries")
	}
	idx := c.FieldIndex()
	if _, ok := idx[c.Entries[0].Field]; !ok {
		t.Fatalf("FieldIndex misses %q", c.Entries[0].Field)
	}
}
