package pack

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	ctl "github.com/sufield/stave/internal/adapters/controls/builtin"
	"github.com/sufield/stave/internal/adapters/predicate"
	"github.com/sufield/stave/internal/core/kernel"
)

func testRegistry(t *testing.T) *Index {
	t.Helper()
	reg, err := NewEmbeddedRegistry()
	if err != nil {
		t.Fatalf("NewEmbeddedRegistry: %v", err)
	}
	return reg
}

func TestListPacksStableOrder(t *testing.T) {
	t.Parallel()
	packs, err := testRegistry(t).ListPacks()
	if err != nil {
		t.Fatalf("ListPacks: %v", err)
	}
	if len(packs) < 2 {
		t.Fatalf("pack count = %d, want >= 2", len(packs))
	}
	if packs[0].Name > packs[1].Name {
		t.Fatalf("packs not sorted: %q > %q", packs[0].Name, packs[1].Name)
	}
}

func TestNewEmbeddedRegistry(t *testing.T) {
	t.Parallel()
	reg := testRegistry(t)
	if strings.TrimSpace(reg.Version()) == "" {
		t.Fatal("expected non-empty registry version")
	}
}

func TestResolveEnabledPacks(t *testing.T) {
	t.Parallel()
	ids, err := testRegistry(t).ResolveEnabledPacks([]string{"s3/public-exposure"})
	if err != nil {
		t.Fatalf("ResolveEnabledPacks error: %v", err)
	}
	if len(ids) != 3 {
		t.Fatalf("resolved IDs = %d, want 3", len(ids))
	}
	if ids[0] != "CTL.S3.POLICY.WRITE.001" {
		t.Fatalf("first id = %q, want %q", ids[0], "CTL.S3.POLICY.WRITE.001")
	}
}

func TestResolveEnabledPacksUnknown(t *testing.T) {
	t.Parallel()
	_, err := testRegistry(t).ResolveEnabledPacks([]string{"does-not-exist"})
	if err == nil {
		t.Fatal("expected error for unknown pack")
	}
}

func TestResolveEnabledPacksDedupSorted(t *testing.T) {
	t.Parallel()
	ids, err := testRegistry(t).ResolveEnabledPacks([]string{"s3/public-exposure", "s3"})
	if err != nil {
		t.Fatalf("ResolveEnabledPacks error: %v", err)
	}
	if len(ids) == 0 {
		t.Fatal("expected non-empty IDs")
	}
	for i := 1; i < len(ids); i++ {
		if ids[i-1] >= ids[i] {
			t.Fatalf("ids not strictly sorted at %d: %q >= %q", i, ids[i-1], ids[i])
		}
	}
}

func TestNewRegistry_AcceptsEmptyPacks(t *testing.T) {
	t.Parallel()
	idx, err := NewIndex([]byte("version: v1\npacks: {}\n"))
	if err != nil {
		t.Fatalf("empty packs should succeed, got: %v", err)
	}
	listed, err := idx.ListPacks()
	if err != nil {
		t.Fatalf("ListPacks: %v", err)
	}
	if len(listed) != 0 {
		t.Fatal("expected zero packs")
	}
}

func TestNewRegistry_RejectsUndefinedControlReference(t *testing.T) {
	t.Parallel()
	_, err := NewIndex([]byte(`
version: v1
packs:
  s3/public-exposure:
    description: Public exposure checks
    controls:
      - CTL.S3.PUBLIC.001
      - CTL.S3.MISSING.999
controls:
  CTL.S3.PUBLIC.001:
    path: internal/controldata/embedded/s3/CTL.S3.PUBLIC.001.yaml
    summary: Public access blocked
`))
	if err == nil {
		t.Fatal("expected error for undefined control reference")
	}
	if !strings.Contains(err.Error(), `undefined control "CTL.S3.MISSING.999"`) {
		t.Fatalf("expected undefined control error, got: %v", err)
	}
}

func TestRegistryValidateStrict(t *testing.T) {
	t.Parallel()
	reg := testRegistry(t)
	if err := reg.ValidateStrict(ctl.EmbeddedFS()); err != nil {
		t.Fatalf("ValidateStrict error: %v", err)
	}
}

func TestRegistryValidateStrict_MissingFile(t *testing.T) {
	t.Parallel()
	reg, err := NewIndex([]byte(`
version: v1
packs:
  s3/public-exposure:
    description: Public exposure checks
    controls:
      - CTL.S3.PUBLIC.001
controls:
  CTL.S3.PUBLIC.001:
    path: internal/controldata/embedded/s3/public/DOES_NOT_EXIST.yaml
    summary: Public access blocked
`))
	if err != nil {
		t.Fatalf("NewIndex error: %v", err)
	}
	err = reg.ValidateStrict(ctl.EmbeddedFS())
	if err == nil {
		t.Fatal("expected strict validation error for missing file")
	}
	if !strings.Contains(err.Error(), "strict validation failed") {
		t.Fatalf("expected strict validation error, got: %v", err)
	}
}

func TestRegistry_ListPacksReturnsClones(t *testing.T) {
	t.Parallel()
	reg := testRegistry(t)
	packs, err := reg.ListPacks()
	if err != nil {
		t.Fatalf("ListPacks: %v", err)
	}
	if len(packs) == 0 || len(packs[0].Controls) == 0 {
		t.Fatal("expected non-empty pack controls")
	}
	original := packs[0].Controls[0]
	packs[0].Controls[0] = "MUTATED"

	fresh, err := reg.ListPacks()
	if err != nil {
		t.Fatalf("ListPacks: %v", err)
	}
	if fresh[0].Controls[0] != original {
		t.Fatalf("registry pack controls mutated via caller slice: got %q want %q", fresh[0].Controls[0], original)
	}
}

func TestRegistry_LookupPackReturnsClone(t *testing.T) {
	t.Parallel()
	reg := testRegistry(t)
	names := reg.PackNames()
	if len(names) == 0 {
		t.Fatal("expected at least one pack")
	}

	p, ok := reg.LookupPack(names[0])
	if !ok || len(p.Controls) == 0 {
		t.Fatalf("expected pack with controls, ok=%v", ok)
	}
	original := p.Controls[0]
	p.Controls[0] = "MUTATED"

	fresh, ok := reg.LookupPack(names[0])
	if !ok {
		t.Fatalf("expected pack lookup ok")
	}
	if fresh.Controls[0] != original {
		t.Fatalf("lookup pack controls mutated via caller slice: got %q want %q", fresh.Controls[0], original)
	}
}

func TestRegistry_ControlRefsReturnsClone(t *testing.T) {
	t.Parallel()
	reg := testRegistry(t)
	refs := reg.ControlRefs()
	if len(refs) == 0 {
		t.Fatal("expected control refs")
	}
	var key kernel.ControlID
	var original ControlRef
	for k, v := range refs {
		key = k
		original = v
		break
	}
	refs[key] = ControlRef{Path: "MUTATED", Summary: "MUTATED"}

	fresh := reg.ControlRefs()
	if !reflect.DeepEqual(fresh[key], original) {
		t.Fatalf("control refs map mutated via caller write: got %+v want %+v", fresh[key], original)
	}
}

// frameworkPacks are the packs that stand for a compliance framework. Their
// names are the keys of the controls' compliance mappings.
var frameworkPacks = []string{
	"cis_aws_v3.0", "fedramp_moderate", "ffiec", "gdpr", "hipaa",
	"iso_27001_2022", "nist_csf_2.0", "pci_dss_v4.0", "soc2",
}

// A framework pack is every control with a mapping to the framework, no more
// and no less.
func TestFrameworkPacksEqualTheMappings(t *testing.T) {
	t.Parallel()
	controls, err := ctl.NewControlStore(ctl.EmbeddedFS(), "embedded", ctl.WithAliasResolver(predicate.ResolverFunc())).All()
	if err != nil {
		t.Fatal(err)
	}
	mapped := map[string][]kernel.ControlID{}
	for i := range controls {
		for framework := range controls[i].Compliance {
			mapped[string(framework)] = append(mapped[string(framework)], controls[i].ID)
		}
	}
	reg := testRegistry(t)
	for _, name := range frameworkPacks {
		p, ok := reg.LookupPack(name)
		want := mapped[name]
		slices.Sort(want)
		if !ok || !slices.Equal(p.Controls, want) {
			t.Errorf("pack %s: %d controls, %d are mapped to it", name, len(p.Controls), len(want))
		}
	}
	// A new framework pack must be in the list above.
	for _, name := range reg.PackNames() {
		if len(mapped[name]) > 0 && !slices.Contains(frameworkPacks, name) {
			t.Errorf("pack %s has the name of a framework but isn't tested as one", name)
		}
	}
}

func TestFrameworkPackErrors(t *testing.T) {
	t.Parallel()
	for name, pack := range map[string]string{
		"no control is mapped": "framework: hippa",
		"its own list as well": "framework: hipaa\n    controls: [CTL.A.B.001]",
	} {
		_, err := NewIndex([]byte("version: v1\npacks:\n  hipaa:\n    " + pack + "\ncontrols:\n  CTL.A.B.001:\n    path: a.yaml\n"))
		if err == nil || !strings.Contains(err.Error(), "Fix: ") {
			t.Errorf("%s: error %v, want one that says the fix", name, err)
		}
	}
}
