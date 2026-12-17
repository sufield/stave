package controldef

import (
	"testing"

	"github.com/sufield/stave/internal/core/asset"
	"github.com/sufield/stave/internal/core/predicate"
)

func rule(field string) PredicateRule { return PredicateRule{Field: predicate.NewFieldPath(field)} }

func TestReadsAnyFieldOf(t *testing.T) {
	bucket := asset.Asset{ID: "b", Type: "storage_bucket", Properties: map[string]any{
		"storage": map[string]any{"visibility": map[string]any{"public_read": true}},
	}}
	cases := []struct {
		name string
		pred UnsafePredicate
		want bool
	}{
		{"reads a present field", UnsafePredicate{Any: []PredicateRule{rule("properties.storage.visibility.public_read")}}, true},
		{"present field nested in all", UnsafePredicate{All: []PredicateRule{rule("properties.reachability.kind"), {Any: []PredicateRule{rule("properties.storage.visibility.public_read")}}}}, true},
		{"only absent fields", UnsafePredicate{All: []PredicateRule{rule("properties.reachability.kind"), rule("properties.reachability.anonymous_path.reachable")}}, false},
		{"only identity fields", UnsafePredicate{All: []PredicateRule{rule("type"), rule("vendor")}}, false},
		{"no field rules", UnsafePredicate{}, true},
	}
	for _, c := range cases {
		ctl := &ControlDefinition{UnsafePredicate: c.pred}
		if got := ctl.ReadsAnyFieldOf(bucket); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
	var nilCtl *ControlDefinition
	if nilCtl.ReadsAnyFieldOf(bucket) {
		t.Error("nil control must not read the asset")
	}
}
