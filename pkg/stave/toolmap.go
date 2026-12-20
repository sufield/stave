package stave

import (
	"context"
	"fmt"

	ctlyaml "github.com/sufield/stave/internal/adapters/controls/yaml"
	"github.com/sufield/stave/internal/app/toolmap"
	"github.com/sufield/stave/internal/chaindata"
	"github.com/sufield/stave/internal/core/capabilities"
	policy "github.com/sufield/stave/internal/core/controldef"
)

type (
	// ToolRegistry is the catalog of offensive tools and their
	// observation prerequisites.
	// Used by: stave-author.
	ToolRegistry = toolmap.Registry
	// ToolCoverageResult reports which tool prerequisites the chain
	// and control catalog covers and which are gaps.
	// Used by: stave-author.
	ToolCoverageResult = toolmap.CoverageResult
	// ToolCoverageGap is one uncovered tool prerequisite.
	ToolCoverageGap = toolmap.Gap
)

// NewToolRegistry returns the built-in offensive tool registry.
// Used by: stave-author.
func NewToolRegistry() *ToolRegistry { return toolmap.NewRegistry() }

// AnalyzeToolCoverage maps every registered tool prerequisite against
// the chains in chainsDir and the controls in controlsDir. An empty
// directory means the embedded chain or control catalog.
// Used by: stave-author.
func AnalyzeToolCoverage(ctx context.Context, registry *ToolRegistry, chainsDir, controlsDir string) (*ToolCoverageResult, error) {
	return toolmap.Analyze(ctx, registry, loadToolmapChains, chainsDir, loadToolmapControls, controlsDir) //nolint:wrapcheck // thin facade pass-through; preserve the callee's error text
}

// loadToolmapControls reads the controls under dir, or the built-in
// catalog when dir is empty.
func loadToolmapControls(ctx context.Context, dir string) ([]policy.ControlDefinition, error) {
	if dir == "" {
		return builtinControls()
	}
	return LoadControlsFromDisk(ctx, dir)
}

// loadToolmapChains reads the chains in dir, or the embedded chain
// catalog when dir is empty.
func loadToolmapChains(dir string) ([]policy.ChainDefinition, error) {
	if dir != "" {
		return toolmap.LoadChains(dir) //nolint:wrapcheck // toolmap.Analyze wraps ("load chains")
	}
	chains, err := ctlyaml.LoadChainsFS(chaindata.FS, "embedded", capabilities.Builtin())
	if err != nil {
		return nil, fmt.Errorf("load embedded chains: %w", err)
	}
	return chains, nil
}

// GenerateToolChainSkeletons writes one chain skeleton per gap into
// outputDir and returns how many were written.
// Used by: stave-author.
func GenerateToolChainSkeletons(gaps []ToolCoverageGap, outputDir string) (int, error) {
	return toolmap.GenerateAll(gaps, outputDir) //nolint:wrapcheck // thin facade pass-through; preserve the callee's error text
}
