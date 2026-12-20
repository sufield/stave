package stave_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sufield/stave/pkg/stave"
	tmpl "github.com/sufield/stave/pkg/stave/template"
)

// The stave-author tool (projects/stave-author) is the only caller of
// these entry points; the stave binary no longer registers the commands.
// Each test runs one entry point against the built-in catalog (or the
// repo's own control and chain trees) and checks the output names what
// the command is for.

const (
	testControlsDir = "../../internal/controls/s3"
	testChainsDir   = "../../internal/chains"
)

func mustContainOut(t *testing.T, what string, out []byte, want string) {
	t.Helper()
	if !bytes.Contains(out, []byte(want)) {
		t.Fatalf("%s: output does not contain %q:\n%.500s", what, want, out)
	}
}

func TestAuthorAPI_CatalogRenderers(t *testing.T) {
	ctx := context.Background()
	for _, format := range []string{"text", "json"} {
		out, err := stave.RenderCatalog(ctx, stave.CatalogOptions{Format: format})
		if err != nil {
			t.Fatalf("RenderCatalog %s: %v", format, err)
		}
		mustContainOut(t, "RenderCatalog "+format, out, "S3")

		out, err = stave.RenderCatalogCoverage(ctx, stave.CatalogCoverageOptions{Format: format})
		if err != nil {
			t.Fatalf("RenderCatalogCoverage %s: %v", format, err)
		}
		mustContainOut(t, "RenderCatalogCoverage "+format, out, "s3")

		out, err = stave.RenderCatalogInspect(ctx, stave.CatalogInspectOptions{ControlID: "CTL.S3.PUBLIC.001", Format: format})
		if err != nil {
			t.Fatalf("RenderCatalogInspect %s: %v", format, err)
		}
		mustContainOut(t, "RenderCatalogInspect "+format, out, "CTL.S3.PUBLIC.001")

		if out, err = stave.RenderMatrix(ctx, stave.MatrixOptions{Format: format}); err != nil || len(out) == 0 {
			t.Fatalf("RenderMatrix %s: %v (%d bytes)", format, err, len(out))
		}
		if out, err = stave.RenderCatalogStats(ctx, stave.CatalogStatsOptions{Format: format}); err != nil || len(out) == 0 {
			t.Fatalf("RenderCatalogStats %s: %v (%d bytes)", format, err, len(out))
		}
		if out, err = stave.RenderTaxonomy(ctx, stave.TaxonomyOptions{Format: format}); err != nil || len(out) == 0 {
			t.Fatalf("RenderTaxonomy %s: %v (%d bytes)", format, err, len(out))
		}
	}
}

func TestAuthorAPI_CatalogGaps(t *testing.T) {
	checklist := filepath.Join(t.TempDir(), "checklist.yaml")
	data := "checks:\n  - id: S3-1\n    title: S3 buckets must not be publicly readable\n"
	if err := os.WriteFile(checklist, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, format := range []string{"text", "json"} {
		out, err := stave.RenderCatalogGaps(context.Background(), stave.CatalogGapsOptions{ChecklistPath: checklist, Format: format})
		if err != nil {
			t.Fatalf("RenderCatalogGaps %s: %v", format, err)
		}
		mustContainOut(t, "RenderCatalogGaps "+format, out, "S3-1")
	}
}

func TestAuthorAPI_CatalogValidate(t *testing.T) {
	// A control without a name is a lint error.
	dir := t.TempDir()
	ctl := "dsl_version: ctrl.v1\nid: CTL.TEST.LINT.001\ndescription: No name.\ntype: unsafe_state\nunsafe_predicate:\n  any:\n    - field: properties.x\n      op: eq\n      value: true\n"
	if err := os.WriteFile(filepath.Join(dir, "CTL.TEST.LINT.001.yaml"), []byte(ctl), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := stave.CatalogValidate(context.Background(), stave.CatalogValidateOptions{
		ControlsDir: dir, ChainsDir: t.TempDir(),
	})
	if err != nil {
		t.Fatalf("CatalogValidate: %v", err)
	}
	if !res.HasErrors() || res.IsValid(false) {
		t.Fatalf("a nameless control passed lint: %+v", res)
	}
	_ = res.HasWarnings()
}

func TestAuthorAPI_ControlsCommands(t *testing.T) {
	ctx := context.Background()
	var buf bytes.Buffer
	if err := stave.ListControls(ctx, &buf, stave.ControlListRequest{IncludeBuiltIn: true, OutputFormat: "json", Fields: "id,name", OrderBy: "id"}, nil, nil); err != nil {
		t.Fatalf("ListControls: %v", err)
	}
	mustContainOut(t, "ListControls", buf.Bytes(), "CTL.S3.PUBLIC.001")

	packs, err := stave.ListControlPacks()
	if err != nil || len(packs) == 0 {
		t.Fatalf("ListControlPacks: %v (%d packs)", err, len(packs))
	}

	names := stave.PredicateAliasNames("")
	if len(names) == 0 {
		t.Fatal("PredicateAliasNames returned none")
	}
	if _, err := stave.ResolvePredicateAlias(names[0]); err != nil {
		t.Fatalf("ResolvePredicateAlias(%q): %v", names[0], err)
	}
	if len(stave.ListPredicateAliases("")) == 0 || len(stave.SupportedOperators()) == 0 {
		t.Fatal("alias metadata or operator list is empty")
	}

	sev, err := stave.ParseControlSeverity("high")
	if err != nil {
		t.Fatalf("ParseControlSeverity: %v", err)
	}
	controls, err := stave.BuiltinControls()
	if err != nil {
		t.Fatal(err)
	}
	hits := stave.SearchControls(controls, stave.ControlSearchFilter{Query: "public", Severity: sev})
	if len(hits) == 0 {
		t.Fatal("SearchControls found no high-severity public controls")
	}
	report := stave.AnalyzeCatalogQuality(stave.CatalogQualityInput{Controls: controls})
	if report.TotalControls != len(controls) {
		t.Fatalf("AnalyzeCatalogQuality counted %d controls, want %d", report.TotalControls, len(controls))
	}
}

func TestAuthorAPI_NormalizeArtifactsCheck(t *testing.T) {
	dir := t.TempDir()
	ctl := "dsl_version: ctrl.v1\nid: CTL.TEST.FMT.001\nname: Fmt\ndescription: Fmt test.\ntype: unsafe_state\nunsafe_predicate:\n  any:\n    - field: properties.x\n      op: eq\n      value: true\n"
	if err := os.WriteFile(filepath.Join(dir, "CTL.TEST.FMT.001.yaml"), []byte(ctl), 0o600); err != nil {
		t.Fatal(err)
	}
	var wrote bool
	_, err := stave.NormalizeArtifacts(context.Background(), stave.ArtifactNormalizationConfig{
		SourcePath: dir,
		VerifyOnly: true,
		Reader:     os.ReadFile,
		Writer:     func(string, []byte) error { wrote = true; return nil },
	})
	if wrote {
		t.Fatal("NormalizeArtifacts wrote a file in check mode")
	}
	_ = err // a non-canonical file is reported as an error in check mode
}

func TestAuthorAPI_ExpandAndDiff(t *testing.T) {
	ctx := context.Background()
	out, err := stave.ExpandList(ctx, "", "json")
	if err != nil {
		t.Fatalf("ExpandList: %v", err)
	}
	mustContainOut(t, "ExpandList", out, "ghost-reference")
	out, err = stave.ExpandArchetype(ctx, "", "ghost-reference", "", "", "text")
	if err != nil {
		t.Fatalf("ExpandArchetype: %v", err)
	}
	mustContainOut(t, "ExpandArchetype", out, "CTL.")

	out, err = stave.DiffCatalogs(ctx, testControlsDir, testControlsDir, "json")
	if err != nil {
		t.Fatalf("DiffCatalogs: %v", err)
	}
	if len(out) == 0 {
		t.Fatal("DiffCatalogs produced no output")
	}
}

func TestAuthorAPI_Graphs(t *testing.T) {
	out, err := stave.CoverageGraph(context.Background(), stave.CoverageGraphConfig{
		ControlsDir:     testControlsDir,
		ObservationsDir: "../../testdata/e2e/e2e-s3-golden-path/observations",
		Format:          "json",
	})
	if err != nil {
		t.Fatalf("CoverageGraph: %v", err)
	}
	mustContainOut(t, "CoverageGraph", out, "CTL.S3")

	report, err := stave.GraphSilos(stave.SiloConfig{ChainsDir: testChainsDir, MinControls: 1})
	if err != nil {
		t.Fatalf("GraphSilos: %v", err)
	}
	_, _, _ = report.HasSilos(), report.HasMostConnected(), report.HasUnevaluatedAssetTypes()
	if out, err = stave.GraphSilosJSON(stave.SiloConfig{ChainsDir: testChainsDir}); err != nil || !strings.HasPrefix(string(out), "{") {
		t.Fatalf("GraphSilosJSON: %v", err)
	}
}

func TestAuthorAPI_AttackMaps(t *testing.T) {
	ctx := context.Background()
	out, err := stave.MapAttackCoverage(ctx, "", 2, nil, "json")
	if err != nil {
		t.Fatalf("MapAttackCoverage: %v", err)
	}
	if len(out) == 0 {
		t.Fatal("MapAttackCoverage produced no output")
	}

	res, err := stave.AnalyzeToolCoverage(ctx, stave.NewToolRegistry(), testChainsDir, testControlsDir)
	if err != nil {
		t.Fatalf("AnalyzeToolCoverage: %v", err)
	}
	n, err := stave.GenerateToolChainSkeletons(res.Gaps, t.TempDir())
	if err != nil {
		t.Fatalf("GenerateToolChainSkeletons: %v", err)
	}
	if n != len(res.Gaps) {
		t.Fatalf("wrote %d skeletons for %d gaps", n, len(res.Gaps))
	}
}

func TestAuthorAPI_TemplatesLoadAll(t *testing.T) {
	all, err := tmpl.LoadAll("", tmpl.BuiltinFS())
	if err != nil {
		t.Fatalf("LoadAll: %v", err)
	}
	if len(all) == 0 {
		t.Fatal("no built-in templates")
	}
}

// `stave-author map attack` without --chains reads the embedded chain
// catalog; it used to fail with "read dir : open :".
func TestAnalyzeToolCoverage_EmbeddedChainsWhenNoDir(t *testing.T) {
	fromDir, err := stave.AnalyzeToolCoverage(context.Background(), stave.NewToolRegistry(), testChainsDir, testControlsDir)
	if err != nil {
		t.Fatal(err)
	}
	embedded, err := stave.AnalyzeToolCoverage(context.Background(), stave.NewToolRegistry(), "", testControlsDir)
	if err != nil {
		t.Fatalf("AnalyzeToolCoverage with no chains dir: %v", err)
	}
	if embedded.Total() == 0 || len(embedded.Covered) != len(fromDir.Covered) {
		t.Fatalf("embedded chains cover %d prerequisites, the chains tree covers %d", len(embedded.Covered), len(fromDir.Covered))
	}
}

// An empty controls directory means the built-in catalog; it used to fail
// with "walk : lstat :".
func TestAnalyzeToolCoverage_BuiltinControlsWhenNoDir(t *testing.T) {
	res, err := stave.AnalyzeToolCoverage(context.Background(), stave.NewToolRegistry(), "", "")
	if err != nil {
		t.Fatalf("AnalyzeToolCoverage with no dirs: %v", err)
	}
	if len(res.Covered) == 0 {
		t.Fatal("embedded chains and built-in controls cover no tool prerequisite")
	}
}
