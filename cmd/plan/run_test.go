package plan

import (
	"reflect"
	"testing"

	applyops "github.com/sufield/stave/internal/cli/ops/apply"
	"github.com/sufield/stave/pkg/stave/pack"
)

func TestExpandOneRowPerAssetTypeAndField(t *testing.T) {
	controls := []pack.ServiceControl{
		{ControlID: "A", Service: "iam", Severity: "high"},
		{ControlID: "B", Service: "iam", Severity: "low"},
	}
	sums := map[string]applyops.ControlSummary{
		"A": {AssetTypes: []string{"aws_iam_user", "aws_iam_role"}, Fields: []string{"properties.x", "properties.y"}},
		"B": {}, // reads no typed field: still listed once
	}
	got := expand(controls, sums)
	want := []row{
		{"A", "iam", "high", "aws_iam_user", "properties.x"},
		{"A", "iam", "high", "aws_iam_user", "properties.y"},
		{"A", "iam", "high", "aws_iam_role", "properties.x"},
		{"A", "iam", "high", "aws_iam_role", "properties.y"},
		{"B", "iam", "low", "", ""},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v\nwant %+v", got, want)
	}
}
