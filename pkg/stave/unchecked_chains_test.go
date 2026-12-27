package stave_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sufield/stave/pkg/stave"
)

// uncheckedChain is an entry of out.v0.1's unchecked_chains.
type uncheckedChain struct {
	Chain             string   `json:"chain"`
	Severity          string   `json:"severity"`
	ScopeID           string   `json:"scope_id"`
	ControlsFailing   []string `json:"controls_failing"`
	ControlsUndecided []string `json:"controls_undecided"`
	MissingFields     []string `json:"missing_fields"`
}

// uncheckedConfig writes controls CTL.T.A.001 to CTL.T.C.001, which fail when
// a, b or c is true, one chain over them with this threshold, and one snapshot
// of the buckets, given as id -> properties JSON.
func uncheckedConfig(t *testing.T, threshold int, buckets map[string]string) stave.Config {
	t.Helper()
	dir := t.TempDir()
	write := func(name, text string) {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []string{"a", "b", "c"} {
		id := "CTL.T." + strings.ToUpper(c) + ".001"
		write("controls/"+id+".yaml", fmt.Sprintf(`dsl_version: ctrl.v1
id: %s
name: %s must be off
description: Test control.
domain: exposure
severity: high
type: unsafe_state
classification: state_assertion
applicable_asset_types: [aws_s3_bucket]
unsafe_predicate:
  all:
    - field: properties.%s
      op: eq
      value: true
`, id, c, c))
	}
	write("chains/abc.yaml", fmt.Sprintf(`id: abc
description: Test chain.
controls: [CTL.T.A.001, CTL.T.B.001, CTL.T.C.001]
escalation_threshold: %d
compound_severity: critical
`, threshold))
	var assets []string
	for id, props := range buckets {
		assets = append(assets, `{"id":"`+id+`","type":"aws_s3_bucket","vendor":"aws","properties":`+props+`}`)
	}
	slices.Sort(assets)
	write("obs/2026-01-02T000000Z.json", `{"schema_version":"obs.v0.1","captured_at":"2026-01-02T00:00:00Z","source":"deployed","assets":[`+strings.Join(assets, ",")+`]}`)
	return stave.Config{
		SnapshotsDir: filepath.Join(dir, "obs"),
		ControlsDir:  filepath.Join(dir, "controls"),
		ChainsDir:    filepath.Join(dir, "chains"),
		EvalTime:     time.Date(2026, 1, 15, 0, 0, 0, 0, time.UTC),
	}
}

// A chain is not fully checked when it did not fire, one of its controls
// fails, and the undecided ones could take it to its threshold.
func TestUncheckedChains(t *testing.T) {
	listed := func(scope string, undecided, missing []string) []uncheckedChain {
		return []uncheckedChain{{"abc", "critical", scope, []string{"CTL.T.A.001"}, undecided, missing}}
	}
	for _, tc := range []struct {
		name      string
		threshold int
		buckets   map[string]string
		want      []uncheckedChain
	}{
		{"1 failing + 1 undecided of 2", 2, map[string]string{"x": `{"a":true,"b":false}`},
			listed("x", []string{"CTL.T.C.001"}, []string{"c"})},
		{"1 failing + 2 undecided of 3", 3, map[string]string{"x": `{"a":true}`},
			listed("x", []string{"CTL.T.B.001", "CTL.T.C.001"}, []string{"b", "c"})},
		{"1 failing + 1 undecided of 3", 3, map[string]string{"x": `{"a":true,"b":false}`}, nil},
		{"no failing control", 2, map[string]string{"x": `{"a":false}`}, nil},
		{"the chain fired", 2, map[string]string{"x": `{"a":true,"b":true}`}, nil},
		{"undecided on another bucket", 2, map[string]string{
			"x": `{"a":true,"b":false,"c":false}`, "y": `{"a":false}`}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := stave.ApplyJSON(context.Background(), uncheckedConfig(t, tc.threshold, tc.buckets))
			if err != nil {
				t.Fatal(err)
			}
			var out struct {
				UncheckedChains []uncheckedChain `json:"unchecked_chains"`
			}
			if err := json.Unmarshal(raw, &out); err != nil {
				t.Fatal(err)
			}
			if got, want := fmt.Sprint(out.UncheckedChains), fmt.Sprint(tc.want); got != want {
				t.Errorf("unchecked_chains = %s, want %s", got, want)
			}
			a, err := stave.Apply(context.Background(), uncheckedConfig(t, tc.threshold, tc.buckets))
			if err != nil {
				t.Fatal(err)
			}
			if got, want := fmt.Sprint(a.UncheckedChains), fmt.Sprint(tc.want); got != want {
				t.Errorf("Assessment.UncheckedChains = %s, want %s", got, want)
			}
		})
	}
}
