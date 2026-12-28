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

// A chain with scope account can't group a resource without account_id. When
// that alone may have kept it from firing, it is listed once, and account_id is
// among the missing fields. It never fires, and no account is guessed.
func TestUncheckedChainsWithoutAccountID(t *testing.T) {
	const a, b, none = `{"a":true,"b":false,"c":false`, `{"a":false,"b":true,"c":false`, `{"a":false,"b":false,"c":false`
	const acct1, acct2 = `,"account_id":"111122223333"}`, `,"account_id":"444455556666"}`
	A, B, C := "CTL.T.A.001", "CTL.T.B.001", "CTL.T.C.001"
	entry := func(scope string, failing, undecided, missing []string) uncheckedChain {
		return uncheckedChain{"abc", "critical", scope, failing, undecided, missing}
	}
	account := []string{"account_id"}
	for _, tc := range []struct {
		name     string
		required string
		buckets  map[string]string
		fires    int
		want     []uncheckedChain
	}{
		{"two resources without it", "", map[string]string{"x": a + "}", "y": b + "}"}, 0,
			[]uncheckedChain{entry("", []string{A, B}, nil, account)}},
		{"one entry for many resources", "", map[string]string{"x": a + "}", "y": b + "}", "z": a + "}"}, 0,
			[]uncheckedChain{entry("", []string{A, B}, nil, account)}},
		{"one resource alone fails enough", "", map[string]string{"x": `{"a":true,"b":true,"c":false}`}, 0,
			[]uncheckedChain{entry("", []string{A, B}, nil, account)}},
		{"failing and undecided", "", map[string]string{"x": a + "}", "y": `{"a":false,"b":false}`}, 0,
			[]uncheckedChain{entry("", []string{A}, []string{C}, []string{"account_id", "c"})}},
		{"below the threshold", "", map[string]string{"x": a + "}", "y": none + "}"}, 0, nil},
		{"nothing fails", "", map[string]string{"x": `{"a":false}`}, 0, nil},
		{"a required control holds", C, map[string]string{"x": a + "}", "y": b + "}"}, 0, nil},
		{"a required control is undecided", C, map[string]string{"x": a + "}", "y": `{"a":false,"b":false}`}, 0,
			[]uncheckedChain{entry("", []string{A}, []string{C}, []string{"account_id", "c"})}},
		{"every resource has it", "", map[string]string{"x": a + acct1, "y": b + acct2}, 0, nil},
		{"one resource has it, the other may be in the same account", "", map[string]string{"x": a + acct1, "y": b + "}"}, 0,
			[]uncheckedChain{entry("", []string{A, B}, nil, account)}},
		{"the one without it adds nothing", "", map[string]string{"x": a + acct1, "y": none + "}"}, 0, nil},
		{"undecided with it, nothing without it", "", map[string]string{"x": `{"a":true,"b":false` + acct1, "y": none + "}"}, 0,
			[]uncheckedChain{entry("111122223333", []string{A}, []string{C}, []string{"c"})}},
		{"fires where it is known", "", map[string]string{"x": `{"a":true,"b":true,"c":false` + acct1, "y": a + "}"}, 1, nil},
		{"fires where it is known, and may fire elsewhere", "", map[string]string{"x": `{"a":true,"b":true,"c":false` + acct1, "y": `{"a":true,"b":true,"c":false}`}, 1,
			[]uncheckedChain{entry("", []string{A, B}, nil, account)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := uncheckedConfig(t, 2, tc.buckets)
			chain := filepath.Join(cfg.ChainsDir, "abc.yaml")
			text, err := os.ReadFile(chain)
			if err != nil {
				t.Fatal(err)
			}
			text = append(text, "scope: account\n"...)
			if tc.required != "" {
				text = append(text, "required_controls: ["+tc.required+"]\n"...)
			}
			if err := os.WriteFile(chain, text, 0o600); err != nil {
				t.Fatal(err)
			}
			got, err := stave.Apply(context.Background(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			if len(got.ChainFindings) != tc.fires {
				t.Errorf("%d chains fired, want %d", len(got.ChainFindings), tc.fires)
			}
			if g, w := fmt.Sprint(got.UncheckedChains), fmt.Sprint(tc.want); g != w {
				t.Errorf("UncheckedChains = %s, want %s", g, w)
			}
			raw, err := stave.ApplyJSON(context.Background(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(raw), `"controls_undecided":null`) || strings.Contains(string(raw), `"controls_undecided": null`) {
				t.Error("controls_undecided is null, want a list")
			}
		})
	}
}

// The same for a chain with scope_field: a resource without the field may
// belong to any group. A resource that the others name by its own ID, such as a
// role by its ARN, isn't missing anything.
func TestUncheckedChainsWithoutScopeField(t *testing.T) {
	const (
		A, B, C = "CTL.T.A.001", "CTL.T.B.001", "CTL.T.C.001"
		a       = `{"a":true,"b":false,"c":false`
		b       = `{"a":false,"b":true,"c":false`
		both    = `{"a":true,"b":true,"c":false`
		none    = `{"a":false,"b":false,"c":false`
		toY     = `,"net":{"link":"y"}}`
		toOther = `,"net":{"link":"other"}}`
	)
	entry := func(scope string, failing, undecided, missing []string) []uncheckedChain {
		return []uncheckedChain{{"abc", "critical", scope, failing, undecided, missing}}
	}
	missing := entry("", []string{A, B}, nil, []string{"net.link"})
	byID := "linked_by_id: [" + B + "]\n"
	for _, tc := range []struct {
		name, chain string
		buckets     map[string]string
		fires       int
		want        []uncheckedChain
	}{
		{"both have it", "", map[string]string{"x": a + toOther, "z": b + toOther}, 1, nil},
		{"both have it, and it differs", "", map[string]string{"x": a + toOther, "z": b + toY}, 0, nil},
		{"neither has it", "", map[string]string{"x": a + "}", "z": b + "}"}, 0, missing},
		{"one lacks it", "", map[string]string{"x": a + "}", "z": b + toOther}, 0, missing},
		{"one entry for many", "", map[string]string{"x": a + "}", "y": a + "}", "z": b + "}"}, 0, missing},
		{"below the threshold", "", map[string]string{"x": a + "}", "z": none + "}"}, 0, nil},
		{"a required control holds", "required_controls: [" + C + "]\n", map[string]string{"x": a + "}", "z": b + "}"}, 0, nil},
		{"undecided elsewhere", "", map[string]string{"x": a + "}", "z": `{"a":false,"b":false}`}, 0,
			entry("", []string{A}, []string{C}, []string{"c", "net.link"})},
		{"one resource fires alone", "", map[string]string{"x": both + "}", "z": none + "}"}, 1, nil},
		{"one resource is undecided alone", "", map[string]string{"x": `{"a":true,"b":false}`}, 0,
			entry("x", []string{A}, []string{C}, []string{"c"})},

		{"its ID is the link", byID, map[string]string{"x": a + toY, "y": b + "}"}, 1, nil},
		{"its ID is the link, not declared", "", map[string]string{"x": a + toY, "y": b + "}"}, 1, nil},
		{"its ID is not what the other names", byID, map[string]string{"x": a + toOther, "y": b + "}"}, 0, nil},
		{"the other one lacks the field", byID, map[string]string{"x": a + "}", "y": b + "}"}, 0, missing},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := uncheckedConfig(t, 2, tc.buckets)
			path := filepath.Join(cfg.ChainsDir, "abc.yaml")
			text, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, append(text, "scope_field: properties.net.link\n"+tc.chain...), 0o600); err != nil {
				t.Fatal(err)
			}
			got, err := stave.Apply(context.Background(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			if len(got.ChainFindings) != tc.fires {
				t.Errorf("%d chains fired, want %d", len(got.ChainFindings), tc.fires)
			}
			if g, w := fmt.Sprint(got.UncheckedChains), fmt.Sprint(tc.want); g != w {
				t.Errorf("UncheckedChains = %s, want %s", g, w)
			}
		})
	}
}
