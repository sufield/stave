package builtin

import (
	"io/fs"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/sufield/stave/internal/adapters/predicate"
	"github.com/sufield/stave/internal/contracts/validator"
	policy "github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/internal/core/kernel"
)

func testRegistry() *ControlStore {
	return NewControlStore(EmbeddedFS(), "embedded", WithAliasResolver(predicate.ResolverFunc()))
}

func TestLoadAll(t *testing.T) {
	t.Parallel()
	controls, err := testRegistry().All()
	if err != nil {
		t.Fatalf("All failed: %v", err)
	}
	if len(controls) == 0 {
		t.Fatal("expected at least one embedded control")
	}

	// Verify sorted by ID
	for i := 1; i < len(controls); i++ {
		if controls[i].ID < controls[i-1].ID {
			t.Errorf("controls not sorted: %s < %s at index %d", controls[i].ID, controls[i-1].ID, i)
		}
	}

	// Verify known control exists with domain and scope_tags parsed
	found := false
	for _, ctl := range controls {
		if ctl.ID == "CTL.S3.PUBLIC.001" {
			found = true
			if ctl.Domain != "exposure" {
				t.Errorf("CTL.S3.PUBLIC.001 domain: got %q, want %q", ctl.Domain, "exposure")
			}
			if len(ctl.ScopeTags) < 2 {
				t.Errorf("CTL.S3.PUBLIC.001 scope_tags: got %v, want at least [aws, s3]", ctl.ScopeTags)
			}
			break
		}
	}
	if !found {
		t.Error("CTL.S3.PUBLIC.001 not found in embedded controls")
	}
}

func TestLoadFiltered_ByScopeTags(t *testing.T) {
	t.Parallel()
	selectors := []Selector{
		{Tags: []string{"aws", "s3"}},
	}
	controls, err := testRegistry().Filtered(selectors)
	if err != nil {
		t.Fatalf("Filtered failed: %v", err)
	}
	if len(controls) == 0 {
		t.Fatal("expected at least one control matching aws/s3 tags")
	}

	// Verify all returned controls have the required tags
	for _, ctl := range controls {
		tags := make(map[kernel.ScopeTag]struct{}, len(ctl.ScopeTags))
		for _, tag := range ctl.ScopeTags {
			tags[tag] = struct{}{}
		}
		if _, ok1 := tags["aws"]; !ok1 {
			t.Errorf("control %s scope_tags %v does not contain [aws, s3]", ctl.ID, ctl.ScopeTags)
		} else if _, ok2 := tags["s3"]; !ok2 {
			t.Errorf("control %s scope_tags %v does not contain [aws, s3]", ctl.ID, ctl.ScopeTags)
		}
	}
}

func TestLoadFiltered_EmptySelectors(t *testing.T) {
	t.Parallel()
	reg := testRegistry()
	all, err := reg.All()
	if err != nil {
		t.Fatalf("All failed: %v", err)
	}
	filtered, err := reg.Filtered(nil)
	if err != nil {
		t.Fatalf("Filtered(nil) failed: %v", err)
	}
	if len(all) != len(filtered) {
		t.Errorf("empty selectors: got %d controls, want %d", len(filtered), len(all))
	}
}

func TestLoadAll_NoDuplicateIDs(t *testing.T) {
	t.Parallel()
	controls, err := testRegistry().All()
	if err != nil {
		t.Fatalf("All failed: %v", err)
	}
	seen := make(map[kernel.ControlID]struct{}, len(controls))
	for _, ctl := range controls {
		if _, ok := seen[ctl.ID]; ok {
			t.Errorf("duplicate control ID: %s", ctl.ID)
		}
		seen[ctl.ID] = struct{}{}
	}
}

func TestLoadAll_AllControlsHaveTaxonomy(t *testing.T) {
	t.Parallel()
	controls, err := testRegistry().All()
	if err != nil {
		t.Fatalf("All failed: %v", err)
	}
	var missing []kernel.ControlID
	for _, ctl := range controls {
		if len(ctl.Taxonomy) == 0 {
			missing = append(missing, ctl.ID)
		}
	}
	if len(missing) > 0 {
		t.Errorf("%d/%d controls have no taxonomy (first 5: %v)",
			len(missing), len(controls), missing[:min(5, len(missing))])
	}
}

func TestLoadAll_AliasesAreExpanded(t *testing.T) {
	t.Parallel()
	controls, err := testRegistry().All()
	if err != nil {
		t.Fatalf("All failed: %v", err)
	}
	for _, ctl := range controls {
		if ctl.UnsafePredicateAlias == "" {
			continue
		}
		if len(ctl.UnsafePredicate.Any) == 0 && len(ctl.UnsafePredicate.All) == 0 {
			t.Errorf("control %s has unsafe_predicate_alias %q but UnsafePredicate was not expanded",
				ctl.ID, ctl.UnsafePredicateAlias)
		}
	}
}

// ControlIDs reads the IDs from the file names, so each name must be the ID.
func TestControlIDsMatchTheLoadedControls(t *testing.T) {
	t.Parallel()
	got, err := ControlIDs()
	if err != nil {
		t.Fatal(err)
	}
	controls, err := testRegistry().All()
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(got)
	want := make([]kernel.ControlID, len(controls)) // All is sorted by ID
	for i := range controls {
		want[i] = controls[i].ID
	}
	if !slices.Equal(got, want) {
		t.Errorf("%d file names, %d control IDs, and they differ: name each control's file <id>.yaml", len(got), len(want))
	}
}

// The program doesn't check its own controls against the schema on every run,
// so this test does, over the whole catalog.
func TestEmbeddedControlsMatchTheSchema(t *testing.T) {
	t.Parallel()
	v := validator.New()
	files, err := controlFiles(EmbeddedFS(), "embedded")
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range files {
		data, err := fs.ReadFile(EmbeddedFS(), path)
		if err != nil {
			t.Fatal(err)
		}
		issues, err := v.ValidateControlYAML(data, validator.WithPrefix(path))
		if err != nil {
			t.Errorf("%s: %v", path, err)
		} else if issues.Failed() {
			t.Errorf("%s: %v", path, issues)
		}
	}
	if len(files) < 3000 {
		t.Errorf("checked only %d controls", len(files))
	}
}

// A control that can't be read stops the program, for the catalog and for one ID.
func TestUnreadableEmbeddedControlIsAnError(t *testing.T) {
	t.Parallel()
	store := NewControlStore(fstest.MapFS{
		"embedded/CTL.TEST.BAD.001.yaml": {Data: []byte("id: [not closed")},
	}, "embedded")
	if _, err := store.All(); err == nil || !strings.Contains(err.Error(), "CTL.TEST.BAD.001.yaml") {
		t.Errorf("All: %v, want an error that names the file", err)
	}
	if _, err := store.ByID("CTL.TEST.BAD.001"); err == nil || !strings.Contains(err.Error(), "CTL.TEST.BAD.001.yaml") {
		t.Errorf("ByID: %v, want an error that names the file", err)
	}
}

func TestByIDReadsOnlyThatControl(t *testing.T) {
	t.Parallel()
	all, err := testRegistry().All()
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(all, func(c policy.ControlDefinition) bool { return c.UnsafePredicateAlias != "" })
	one, err := testRegistry().ByID(all[i].ID)
	if err != nil || one == nil || !reflect.DeepEqual(one.UnsafePredicate, all[i].UnsafePredicate) {
		t.Errorf("ByID(%s) = %v, %v; want the control of the catalog", all[i].ID, one, err)
	}
	store := NewControlStore(fstest.MapFS{
		"embedded/CTL.TEST.BAD.001.yaml": {Data: []byte("id: [not closed")},
	}, "embedded")
	if one, err := store.ByID("CTL.TEST.OTHER.001"); one != nil || err != nil {
		t.Errorf("unknown ID: %v, %v; want nil and no error, without reading the other file", one, err)
	}
}
