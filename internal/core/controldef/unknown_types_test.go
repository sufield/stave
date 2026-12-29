package controldef

import (
	"reflect"
	"slices"
	"testing"

	"github.com/sufield/stave/internal/core/asset"
	"github.com/sufield/stave/internal/core/kernel"
	"github.com/sufield/stave/internal/core/predicate"
)

func TestUnknownAssetTypes(t *testing.T) {
	controls := []ControlDefinition{
		{ApplicableAssetTypes: []kernel.AssetType{"aws_s3_bucket"}},
		{UnsafePredicate: UnsafePredicate{Any: []PredicateRule{rule("properties.widget.open")}}}, // applies to every type
	}
	widget := map[string]any{"widget": map[string]any{"open": true}}
	snaps := []asset.Snapshot{
		{Assets: []asset.Asset{{ID: "1", Type: "zeta"}, {ID: "2", Type: "aws_s3_bucket"}, {ID: "3", Type: "acme_widget"}}},
		{Assets: []asset.Asset{{ID: "4", Type: "acme_widget", Properties: widget}, {ID: "5", Type: "alpha"}, {ID: "6", Type: "zeta"}}},
	}
	want := []kernel.AssetType{"alpha", "zeta"}
	if got := UnknownAssetTypes(controls, snaps); !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestAssetTypesByKind(t *testing.T) {
	requires := func(field, value string, types ...kernel.AssetType) ControlDefinition {
		return ControlDefinition{ApplicableAssetTypes: types, UnsafePredicate: UnsafePredicate{All: []PredicateRule{
			{Field: predicate.NewFieldPath(field), Op: predicate.OpEq, Value: NewOperand(value)},
		}}}
	}
	other := requires("properties.db.kind", "cluster", "not_this")
	other.UnsafePredicate.All[0].Op = predicate.OpNe
	controls := []ControlDefinition{
		requires("properties.db.kind", "cluster", "b", "a"),
		requires("properties.db.kind", "cluster", "a", "c"),
		requires("properties.compute.kind", "cluster", "other_field"),
		requires("properties.db.kind", "instance", "other_value"),
		requires("properties.db.engine", "cluster", "not_a_kind"),
		requires("properties.db.kind", "cluster"), // lists no types
		other,
	}
	db := func(kind any) map[string]any { return map[string]any{"db": map[string]any{"kind": kind}} }
	snaps := []asset.Snapshot{{Assets: []asset.Asset{
		{ID: "1", Type: "unknown", Properties: db("cluster")},
		{ID: "2", Type: "unknown", Properties: db("nonsense")},
		{ID: "3", Type: "number", Properties: db(7)},
		{ID: "4", Type: "a", Properties: db("cluster")}, // a control lists this type
	}}}
	want := map[kernel.AssetType]map[string][]kernel.AssetType{"unknown": {"cluster": {"a", "b", "c"}}}
	if got := AssetTypesByKind(controls, snaps); !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}
