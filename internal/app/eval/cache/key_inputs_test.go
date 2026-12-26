package cache

import (
	"encoding"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	policy "github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/internal/core/evaluation"
)

// notInKey lists the fields encoding/json drops from a key input on purpose,
// with the reason leaving them out cannot serve a stale report.
var notInKey = map[string]string{
	"ControlDefinition.Tests":      "lint fixtures; evaluation never reads them",
	"ControlDefinition.prepared":   "derived from Params, which is in the key",
	"ExemptionConfig.exactMatches": "lookup index derived from Assets",
	"ExemptionConfig.globMatches":  "lookup index derived from Assets",
	"ExemptionConfig.once":         "guards the lookup index",
}

// TestKeyInputs_NoFieldIsDropped walks every type hashed into the key and
// fails on a field encoding/json would drop without an error: this is how
// acknowledgment and exception rules became {}.
func TestKeyInputs_NoFieldIsDropped(t *testing.T) {
	jsonM := reflect.TypeFor[json.Marshaler]()
	textM := reflect.TypeFor[encoding.TextMarshaler]()
	seen := map[reflect.Type]bool{}
	var walk func(reflect.Type)
	walk = func(typ reflect.Type) {
		if seen[typ] {
			return
		}
		seen[typ] = true
		switch typ.Kind() {
		case reflect.Pointer, reflect.Slice, reflect.Array, reflect.Map:
			walk(typ.Elem())
			return
		case reflect.Struct:
		default:
			return
		}
		// A type that writes its own JSON is checked by the value tests below.
		if p := reflect.PointerTo(typ); p.Implements(jsonM) || p.Implements(textM) {
			return
		}
		for i := range typ.NumField() {
			f := typ.Field(i)
			name := typ.Name() + "." + f.Name
			if !f.IsExported() || f.Tag.Get("json") == "-" {
				if notInKey[name] == "" {
					t.Errorf("%s is dropped from the cache key: give %s a MarshalJSON, or add the field to notInKey with the reason", name, typ.Name())
				}
				continue
			}
			walk(f.Type)
		}
	}
	walk(reflect.TypeFor[ConfigForDigest]())
	walk(reflect.TypeFor[policy.ControlDefinition]())
	walk(reflect.TypeFor[policy.ChainDefinition]())
	walk(reflect.TypeFor[evaluation.InputHashes]())
}

// TestKeyInputs_RulesDoNotMarshalToEmpty covers every config in
// ConfigForDigest that holds rules. A new config field fails here until it
// has a sample with a rule in it.
func TestKeyInputs_RulesDoNotMarshalToEmpty(t *testing.T) {
	samples := map[string]any{
		"ExemptionRules":      policy.NewExemptionConfig("", []policy.ExemptionRule{{Pattern: "RULE"}}),
		"ExceptionRules":      policy.NewExceptionConfig([]policy.ExceptionRule{{AssetID: "RULE"}}),
		"AcknowledgmentRules": policy.NewAcknowledgmentConfig([]policy.AcknowledgmentRule{{AssetID: "RULE"}}),
	}
	typ := reflect.TypeFor[ConfigForDigest]()
	for i := range typ.NumField() {
		f := typ.Field(i)
		if f.Type.Kind() == reflect.String {
			continue
		}
		sample, ok := samples[f.Name]
		if !ok {
			t.Errorf("ConfigForDigest.%s has no sample in this test", f.Name)
			continue
		}
		b, err := json.Marshal(sample)
		if err != nil || !strings.Contains(string(b), "RULE") {
			t.Errorf("ConfigForDigest.%s marshals to %s (err %v): its rules are not in the cache key", f.Name, b, err)
		}
	}
}

// TestConfigDigest_EveryRuleFieldCounts changes one rule field at a time.
func TestConfigDigest_EveryRuleFieldCounts(t *testing.T) {
	expires, err := policy.ParseExpiryDate("2026-12-31")
	if err != nil {
		t.Fatal(err)
	}
	other := map[reflect.Type]reflect.Value{
		reflect.TypeFor[policy.ExpiryDate](): reflect.ValueOf(expires),
	}
	check := func(rule reflect.Type, digest func(reflect.Value) string) {
		base := digest(reflect.New(rule).Elem())
		for i := range rule.NumField() {
			v := reflect.New(rule).Elem()
			f := v.Field(i)
			switch {
			case other[f.Type()].IsValid():
				f.Set(other[f.Type()])
			case f.Kind() == reflect.String:
				f.SetString("x")
			case f.Kind() == reflect.Slice:
				f.Set(reflect.MakeSlice(f.Type(), 1, 1))
			default:
				t.Fatalf("%s.%s: add a sample value to this test", rule.Name(), rule.Field(i).Name)
			}
			if digest(v) == base {
				t.Errorf("changing %s.%s does not change the config digest", rule.Name(), rule.Field(i).Name)
			}
		}
	}
	check(reflect.TypeFor[policy.AcknowledgmentRule](), func(v reflect.Value) string {
		return must(ComputeConfigDigest(ConfigForDigest{AcknowledgmentRules: policy.NewAcknowledgmentConfig(
			[]policy.AcknowledgmentRule{v.Interface().(policy.AcknowledgmentRule)})}))
	})
	check(reflect.TypeFor[policy.ExceptionRule](), func(v reflect.Value) string {
		return must(ComputeConfigDigest(ConfigForDigest{ExceptionRules: policy.NewExceptionConfig(
			[]policy.ExceptionRule{v.Interface().(policy.ExceptionRule)})}))
	})
	check(reflect.TypeFor[policy.ExemptionRule](), func(v reflect.Value) string {
		return must(ComputeConfigDigest(ConfigForDigest{ExemptionRules: policy.NewExemptionConfig("",
			[]policy.ExemptionRule{v.Interface().(policy.ExemptionRule)})}))
	})
}
