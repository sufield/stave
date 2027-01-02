package cache

import (
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/sufield/stave/internal/core/evaluation"
	"github.com/sufield/stave/internal/core/kernel"
)

// fill sets every exported field below v to a value that isn't zero. A type
// inside itself is filled once.
func fill(v reflect.Value, n *int, in map[reflect.Type]bool) {
	*n++
	if v.Type() == reflect.TypeFor[time.Time]() {
		v.Set(reflect.ValueOf(time.Date(2026, 1, 1, 0, 0, *n, 0, time.UTC)))
		return
	}
	switch v.Type() {
	case reflect.TypeFor[kernel.ControlID]():
		v.SetString(fmt.Sprintf("CTL.TEST.N%d", *n))
		return
	case reflect.TypeFor[evaluation.DriftPattern]():
		v.SetString(string(evaluation.DriftDegraded))
		return
	case reflect.TypeFor[kernel.PrincipalRef]():
		v.SetString("lambda.amazonaws.com")
		return
	case reflect.TypeFor[kernel.Digest]():
		v.SetString(fmt.Sprintf("%064x", *n))
		return
	}
	switch v.Kind() {
	case reflect.String:
		v.SetString(fmt.Sprintf("v%d", *n))
	case reflect.Bool:
		v.SetBool(true)
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		v.SetInt(1)
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		v.SetUint(1)
	case reflect.Float32, reflect.Float64:
		v.SetFloat(0.5)
	case reflect.Interface:
		if v.NumMethod() == 0 {
			// JSON alone would lose each of these types.
			v.Set(reflect.ValueOf([]any{*n, []string{"a"}, map[string]any{"n": *n}, 0.5, nil}))
		}
	case reflect.Pointer:
		if !in[v.Type().Elem()] {
			v.Set(reflect.New(v.Type().Elem()))
			fill(v.Elem(), n, in)
		}
	case reflect.Slice:
		if !in[v.Type().Elem()] {
			v.Set(reflect.MakeSlice(v.Type(), 1, 1))
			fill(v.Index(0), n, in)
		}
	case reflect.Map:
		key, val := reflect.New(v.Type().Key()).Elem(), reflect.New(v.Type().Elem()).Elem()
		fill(key, n, in)
		fill(val, n, in)
		v.Set(reflect.MakeMap(v.Type()))
		v.SetMapIndex(key, val)
	case reflect.Struct:
		in[v.Type()] = true
		for i := range v.NumField() {
			if v.Type().Field(i).IsExported() {
				fill(v.Field(i), n, in)
			}
		}
		delete(in, v.Type())
	default:
	}
}

// lost collects the fields that a and b don't have in common, as Type.Field.
func lost(a, b reflect.Value, name string, out map[string]string) {
	if reflect.DeepEqual(a.Interface(), b.Interface()) {
		return
	}
	switch {
	case a.Kind() == reflect.Struct && a.Type() != reflect.TypeFor[time.Time]():
		for i := range a.NumField() {
			if f := a.Type().Field(i); f.IsExported() {
				lost(a.Field(i), b.Field(i), a.Type().Name()+"."+f.Name, out)
			}
		}
	case a.Kind() == reflect.Pointer && !a.IsNil() && !b.IsNil():
		lost(a.Elem(), b.Elem(), name, out)
	case a.Kind() == reflect.Slice && a.Len() == b.Len() && a.Len() > 0:
		lost(a.Index(0), b.Index(0), name, out)
	default:
		out[name] = fmt.Sprintf("%v, was %v", b.Interface(), a.Interface())
	}
}

// lostOnPurpose are the fields that a cached report doesn't have, with the reason.
var lostOnPurpose = map[string]string{
	"Finding.ControlRemediation":  "taken from the controls of this run (rehydrateControlRemediation)",
	"NearMissChain.Assets":        "only read before the report is saved",
	"ResourceCheck.ShortCoverage": "only read by the engine",
	"Omitted.Violations":          "set while rendering",
	"Omitted.Indeterminate":       "set while rendering",
	"Omitted.UncheckedChains":     "set while rendering",
	"ComplianceReport.EmptyLists": "set while rendering",
	"ComplianceReport.Scope":      "the flags of this run decide",
}

// A report from the cache is the report that was saved. TestKeyInputs checks
// the key; this checks the report.
func TestCache_KeepsEveryField(t *testing.T) {
	kernel.RegisterPrincipalSuffix(".amazonaws.com") // as the AWS provider does
	var want evaluation.ComplianceReport
	n := 0
	fill(reflect.ValueOf(&want).Elem(), &n, map[reflect.Type]bool{})
	c := New(t.TempDir())
	if err := c.Persist(sampleKey(), &want); err != nil {
		t.Fatal(err)
	}
	got, ok := c.Load(sampleKey())
	if !ok {
		t.Fatal("the saved report doesn't load")
	}
	diff := map[string]string{}
	lost(reflect.ValueOf(want), reflect.ValueOf(got), "ComplianceReport", diff)
	for name, what := range diff {
		if lostOnPurpose[name] == "" {
			t.Errorf("%s is lost in the cache: %s", name, what)
		}
	}
	for name := range lostOnPurpose {
		if _, ok := diff[name]; !ok {
			t.Errorf("%s isn't lost: remove it from lostOnPurpose", name)
		}
	}
}
