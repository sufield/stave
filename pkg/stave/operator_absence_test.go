package stave_test

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sufield/stave/internal/core/predicate"
	"github.com/sufield/stave/pkg/stave"
)

// operatorRules has a rule for every operator, on a field that the asset lacks.
// Add a new operator here, and to predicate.DecidesOnAbsence if a missing field
// is an answer for it.
var operatorRules = map[predicate.Operator]string{
	predicate.OpEq:               "field: properties.absent\n      value: true",
	predicate.OpNe:               "field: properties.absent\n      value: true",
	predicate.OpGt:               "field: properties.absent\n      value: 5",
	predicate.OpGte:              "field: properties.absent\n      value: 5",
	predicate.OpLt:               "field: properties.absent\n      value: 5",
	predicate.OpLte:              "field: properties.absent\n      value: 5",
	predicate.OpIn:               "field: properties.absent\n      value: [a, b]",
	predicate.OpContains:         "field: properties.absent\n      value: a",
	predicate.OpListEmpty:        "field: properties.absent",
	predicate.OpNeqField:         "field: properties.absent\n      value: properties.list",
	predicate.OpNotInField:       "field: properties.absent\n      value: properties.list",
	predicate.OpNotSubsetOfField: "field: properties.absent\n      value: properties.list",
	predicate.OpAnyInField:       "field: properties.absent\n      value: properties.list",
	predicate.OpAnyMatch:         "field: properties.absent\n      value: {any: [{field: id, op: eq, value: a}]}",
	predicate.OpMissing:          "field: properties.absent\n      value: true",
	predicate.OpPresent:          "field: properties.absent\n      value: true",
}

// A control on an asset without its field is undecided, for every operator that
// has no answer for a missing field.
func TestEveryOperatorWithoutItsField(t *testing.T) {
	controls, snapshots := t.TempDir(), t.TempDir()
	id := func(op predicate.Operator) string {
		return "CTL.TEST." + strings.ToUpper(strings.ReplaceAll(string(op), "_", "")) + ".001"
	}
	for _, op := range predicate.ListSupported() {
		rule, ok := operatorRules[op]
		if !ok {
			t.Errorf("operator %s: say in operatorRules what it does without its field", op)
			continue
		}
		if rule == "" {
			continue
		}
		writeTestFile(t, filepath.Join(controls, id(op)+".yaml"), fmt.Sprintf(`dsl_version: ctrl.v1
id: %s
name: Test
description: Test.
domain: exposure
severity: high
classification: state_assertion
type: unsafe_state
applicable_asset_types: [aws_s3_bucket]
params: {}
unsafe_predicate:
  all:
    - op: %s
      %s
`, id(op), op, rule))
	}
	for day := 1; day <= 2; day++ {
		writeTestFile(t, filepath.Join(snapshots, fmt.Sprintf("%d.json", day)), fmt.Sprintf(
			`{"schema_version":"obs.v0.1","captured_at":"2026-01-0%dT00:00:00Z","source":"deployed","assets":[{"id":"x","type":"aws_s3_bucket","vendor":"aws","properties":{"storage":{"kind":"bucket"},"list":["a"]}}]}`, day))
	}
	got, err := stave.Apply(t.Context(), stave.Config{SnapshotsDir: snapshots, ControlsDir: controls, SkipChains: true, EvalTime: time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)})
	if err != nil {
		t.Fatal(err)
	}
	for _, op := range predicate.ListSupported() {
		i := slices.IndexFunc(got.Indeterminate, func(f stave.Finding) bool { return string(f.ControlID) == id(op) })
		if want := !predicate.DecidesOnAbsence(op); (i >= 0) != want {
			t.Errorf("operator %s without its field: undecided is %v, want %v", op, i >= 0, want)
		}
	}
}

func writeTestFile(t *testing.T, path, text string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}
