package controlset

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	appcontracts "github.com/sufield/stave/internal/core/contracts"
)

const control = `dsl_version: ctrl.v1
id: %s
name: Bucket must not be public
description: Detect public read exposure.
classification: state_assertion
type: unsafe_state
params: {}
unsafe_predicate:
  any:
    - field: properties.storage.access.public_read
      op: eq
      value: true
`

func controlDir(t *testing.T, ids ...string) string {
	t.Helper()
	dir := t.TempDir()
	for i, id := range ids {
		body := strings.Replace(control, "%s", id, 1)
		if err := os.WriteFile(filepath.Join(dir, string(rune('a'+i))+".yaml"), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestNew(t *testing.T) {
	s := New([]string{"builtin", " ./org/ ", "org", "builtin", "./builtin", ""}, []string{"A", " A ", "B"})
	want := []string{"builtin", "org", "." + string(filepath.Separator) + "builtin"}
	if !slices.Equal(s.Sources, want) {
		t.Errorf("Sources = %q, want %q", s.Sources, want)
	}
	if !slices.Equal(s.Exclude, []string{"A", "B"}) {
		t.Errorf("Exclude = %q", s.Exclude)
	}
	if !(Spec{}).BuiltinOnly() || !New([]string{"builtin"}, nil).BuiltinOnly() || s.BuiltinOnly() {
		t.Error("BuiltinOnly is wrong")
	}
	if got := (Spec{}).Path(); got != "" {
		t.Errorf("builtin-only Path = %q, want empty", got)
	}
}

func TestLoad_BuiltinAndDirMerged(t *testing.T) {
	builtinOnly, err := Spec{}.Load(context.Background(), nil)
	if err != nil || len(builtinOnly) == 0 {
		t.Fatalf("builtin: %d controls, err %v", len(builtinOnly), err)
	}
	dir := controlDir(t, "CTL.ACME.S3.PUBLIC.001")
	merged, err := New([]string{"builtin", dir}, nil).Load(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(merged) != len(builtinOnly)+1 {
		t.Errorf("merged %d controls, want %d", len(merged), len(builtinOnly)+1)
	}
}

func TestLoad_DuplicateIDAcrossSourcesFails(t *testing.T) {
	for name, sources := range map[string][]string{
		"custom reuses a built-in ID": {"builtin", controlDir(t, "CTL.S3.PUBLIC.001")},
		"two folders share an ID":     {controlDir(t, "CTL.ACME.X.001"), controlDir(t, "CTL.ACME.X.001")},
	} {
		_, err := New(sources, nil).Load(context.Background(), nil)
		var fe *appcontracts.FixableError
		if !errors.As(err, &fe) || !strings.Contains(err.Error(), "is in both") {
			t.Errorf("%s: err = %v, want a FixableError naming both sources", name, err)
		}
	}
}

func TestLoad_Exclude(t *testing.T) {
	dir := controlDir(t, "CTL.ACME.A.001", "CTL.ACME.B.001")
	got, err := New([]string{dir}, []string{"CTL.ACME.A.001"}).Load(context.Background(), nil)
	if err != nil || len(got) != 1 || got[0].ID != "CTL.ACME.B.001" {
		t.Fatalf("got %v, err %v; want only CTL.ACME.B.001", got, err)
	}
	_, err = New([]string{dir}, []string{"CTL.ACME.TYPO.001"}).Load(context.Background(), nil)
	var fe *appcontracts.FixableError
	if !errors.As(err, &fe) || !strings.Contains(err.Error(), "CTL.ACME.TYPO.001") {
		t.Errorf("unknown exclude: err = %v, want a FixableError naming the ID", err)
	}
}
