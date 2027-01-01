package engine

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/sufield/stave/internal/core/asset"
	policy "github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/internal/core/predicate"
)

// No built-in control compares two fields of an asset, so the example
// snapshots don't show those conditions.
func TestReadConditions(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	a := asset.Asset{ID: "b", Type: "aws_s3_bucket", Properties: map[string]any{
		"region": "eu-west-1", "home": "us-east-1", "empty": nil, "public": false,
	}}
	lifecycle, err := asset.NewExposureLifecycle(a)
	if err != nil {
		t.Fatal(err)
	}
	if err = lifecycle.RecordCheck(at, false); err != nil {
		t.Fatal(err)
	}
	rule := func(field string, op predicate.Operator, value any) policy.PredicateRule {
		return policy.PredicateRule{Field: predicate.NewFieldPath(field), Op: op, Value: policy.NewOperand(value)}
	}
	ctl := policy.ControlDefinition{Type: policy.TypeUnsafeState, UnsafePredicate: policy.UnsafePredicate{
		All: []policy.PredicateRule{
			rule("properties.region", predicate.OpNeqField, "properties.home"),
			rule("type", predicate.OpEq, "aws_s3_bucket"),
			{Any: []policy.PredicateRule{
				rule("properties.public", predicate.OpEq, true),
				rule("properties.empty", predicate.OpEq, "x"),
				rule("properties.absent", predicate.OpMissing, true),
			}},
			rule("identities", predicate.OpAnyMatch, "x"),
		},
	}}
	got, err := json.Marshal(readConditions(&ctl, lifecycle, nil))
	if err != nil {
		t.Fatal(err)
	}
	const want = `[{"field":"region","operator":"neq_field","expected_field":"properties.home","expected_value":"us-east-1","observed_value":"eu-west-1"},` +
		`{"field":"type","operator":"eq","expected_value":"aws_s3_bucket","observed_value":"aws_s3_bucket"},` +
		`{"field":"public","operator":"eq","expected_value":true,"observed_value":false},` +
		`{"field":"empty","operator":"eq","expected_value":"x","missing":true},` +
		`{"field":"absent","operator":"missing","expected_value":true,"missing":true},` +
		`{"field":"identities","operator":"any_match","expected_value":"x","observed_value":[]}]`
	if string(got) != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}
