package stave

import (
	"context"
	"errors"
	"fmt"
	"io"

	ctlbuiltin "github.com/sufield/stave/internal/adapters/controls/builtin"
	packs "github.com/sufield/stave/internal/adapters/controls/pack"
	"github.com/sufield/stave/internal/adapters/observations"
	builtinpredicate "github.com/sufield/stave/internal/adapters/predicate"
	appartifacts "github.com/sufield/stave/internal/app/artifacts"
	"github.com/sufield/stave/internal/app/catalog"
	"github.com/sufield/stave/internal/app/catalogquality"
	"github.com/sufield/stave/internal/app/catalogsearch"
	"github.com/sufield/stave/internal/core/asset"
	appcontracts "github.com/sufield/stave/internal/core/contracts"
	policy "github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/internal/core/kernel"
)

// Types behind the `stave-author controls` and `stave-author controls fmt` commands.
type (
	// ControlRepository loads control definitions from a directory.
	// Used by: stave-author.
	ControlRepository = appcontracts.ControlRepository
	// ControlSeverity is the ordered severity of a control definition.
	// Used by: stave-author.
	ControlSeverity = policy.Severity
	// AttackStage is a MITRE ATT&CK-aligned attack stage name.
	// Used by: stave-author.
	AttackStage = kernel.AttackStage

	// ControlListRequest configures [ListControls]: source directory,
	// columns, sort order and output format.
	// Used by: stave-author.
	ControlListRequest = catalog.DiscoveryRequest

	// ControlPack is one built-in concern pack.
	// Used by: stave-author.
	ControlPack = packs.Pack

	// ControlSearchFilter narrows [SearchControls].
	// Used by: stave-author.
	ControlSearchFilter = catalogsearch.Filter
	// ControlSearchQuery is the free-text part of a [ControlSearchFilter].
	// Used by: stave-author.
	ControlSearchQuery = catalogsearch.SearchQuery
	// ControlSearchResult is one control matched by [SearchControls].
	// Used by: stave-author.
	ControlSearchResult = catalogsearch.SearchResult

	// CatalogQualityInput configures [AnalyzeCatalogQuality].
	// Used by: stave-author.
	CatalogQualityInput = catalogquality.Input
	// CatalogQualityReport is the metadata-completeness report.
	// Used by: stave-author.
	CatalogQualityReport = catalogquality.Report
	// CatalogQualityField is one metadata field scored by the report.
	// Used by: stave-author.
	CatalogQualityField = catalogquality.MetadataField

	// ArtifactNormalizationConfig configures [NormalizeArtifacts].
	// Used by: stave-author.
	ArtifactNormalizationConfig = appartifacts.NormalizationConfig
	// ArtifactNormalizationMetrics reports what [NormalizeArtifacts] did.
	ArtifactNormalizationMetrics = appartifacts.NormalizationMetrics
)

// ParseControlSeverity parses a severity name such as "high".
// Used by: stave-author.
func ParseControlSeverity(s string) (ControlSeverity, error) { return policy.ParseSeverity(s) } //nolint:wrapcheck // thin facade pass-through; preserve the callee's error text

// ListControls browses controls and writes them to w in the format
// named by req.OutputFormat. When req.IncludeBuiltIn is set it reads the
// built-in catalog, narrowed by filters (selector syntax such as
// "aws/s3/severity:high+"); otherwise it loads req.PolicySource through repo.
// Used by: stave-author.
func ListControls(ctx context.Context, w io.Writer, req ControlListRequest, filters []string, repo ControlRepository) error {
	source, err := controlListSource(req, filters, repo)
	if err != nil {
		return err
	}
	browser := &catalog.CatalogBrowser{Provider: source}
	rows, err := browser.Browse(ctx, req)
	if err != nil {
		return fmt.Errorf("browse controls: %w", err)
	}
	return appartifacts.FormatControlOutput(w, req, rows) //nolint:wrapcheck // thin facade pass-through; preserve the callee's error text
}

func controlListSource(req ControlListRequest, filters []string, repo ControlRepository) (catalog.PolicySource, error) {
	if !req.IncludeBuiltIn {
		if repo == nil {
			return nil, errors.New("create control loader: no control repository")
		}
		return catalog.NewWorkspaceSource(repo, req.PolicySource), nil
	}
	store := builtinControlStore()
	if len(filters) == 0 {
		return catalog.NewLibrarySource(store.All), nil
	}
	selectors := make([]ctlbuiltin.Selector, 0, len(filters))
	for _, pat := range filters {
		sel, err := ctlbuiltin.ParseSelector(pat)
		if err != nil {
			return nil, fmt.Errorf("invalid filter %q: %w", pat, err)
		}
		selectors = append(selectors, sel)
	}
	return catalog.NewLibrarySource(func() ([]policy.ControlDefinition, error) {
		return store.Filtered(selectors)
	}), nil
}

func builtinControlStore() *ctlbuiltin.ControlStore {
	return ctlbuiltin.NewControlStore(
		ctlbuiltin.EmbeddedFS(), "embedded",
		ctlbuiltin.WithAliasResolver(builtinpredicate.ResolverFunc()),
	)
}

// ListControlPacks returns the built-in concern packs.
// Used by: stave-author.
func ListControlPacks() ([]ControlPack, error) {
	reg, err := packs.NewEmbeddedRegistry()
	if err != nil {
		return nil, fmt.Errorf("create pack registry: %w", err)
	}
	items, err := reg.ListPacks()
	if err != nil {
		return nil, fmt.Errorf("list packs: %w", err)
	}
	return items, nil
}

// PredicateAliasNames returns the names of the semantic predicate
// aliases in category ("" for all).
// Used by: stave-author.
func PredicateAliasNames(category string) []string { return builtinpredicate.ListAliases(category) }

// ResolvePredicateAlias returns the predicate tree a semantic alias expands to.
// Used by: stave-author.
func ResolvePredicateAlias(name string) (UnsafePredicate, error) {
	return builtinpredicate.Resolve(name) //nolint:wrapcheck // thin facade pass-through; preserve the callee's error text
}

// SearchControls filters controls by keyword, domain, severity and attack stage.
// Used by: stave-author.
func SearchControls(controls []ControlDefinition, f ControlSearchFilter) []ControlSearchResult {
	return catalogsearch.Search(controls, f)
}

// AnalyzeCatalogQuality scores metadata completeness of the controls in
// input and, when input.AssetTypes is set, reports asset types no
// control covers.
// Used by: stave-author.
func AnalyzeCatalogQuality(input CatalogQualityInput) CatalogQualityReport {
	return catalogquality.Analyze(input)
}

// LoadSnapshotFile loads the observation snapshots in one file.
// Used by: stave-author.
func LoadSnapshotFile(path string) ([]asset.Snapshot, error) { return observations.LoadFile(path) } //nolint:wrapcheck // thin facade pass-through; preserve the callee's error text

// NormalizeArtifacts rewrites (or, with cfg.VerifyOnly, checks) control
// and observation files under cfg.SourcePath in canonical form.
// Used by: stave-author.
func NormalizeArtifacts(ctx context.Context, cfg ArtifactNormalizationConfig) (ArtifactNormalizationMetrics, error) {
	return (&appartifacts.Canonicalizer{}).Normalize(ctx, cfg) //nolint:wrapcheck // thin facade pass-through; preserve the callee's error text
}
