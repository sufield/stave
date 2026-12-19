package stave

import (
	"context"

	"github.com/sufield/stave/internal/app/toolmap"
)

type (
	// ToolRegistry is the catalog of offensive tools and their
	// observation prerequisites.
	ToolRegistry = toolmap.Registry
	// ToolCoverageResult reports which tool prerequisites the chain
	// and control catalog covers and which are gaps.
	ToolCoverageResult = toolmap.CoverageResult
	// ToolCoverageGap is one uncovered tool prerequisite.
	ToolCoverageGap = toolmap.Gap
)

// NewToolRegistry returns the built-in offensive tool registry.
func NewToolRegistry() *ToolRegistry { return toolmap.NewRegistry() }

// AnalyzeToolCoverage maps every registered tool prerequisite against
// the chains in chainsDir and the controls in controlsDir (built-in
// catalog when empty).
func AnalyzeToolCoverage(ctx context.Context, registry *ToolRegistry, chainsDir, controlsDir string) (*ToolCoverageResult, error) {
	return toolmap.Analyze(ctx, registry, chainsDir, LoadControlsFromDisk, controlsDir) //nolint:wrapcheck // thin facade pass-through; preserve the callee's error text
}

// GenerateToolChainSkeletons writes one chain skeleton per gap into
// outputDir and returns how many were written.
func GenerateToolChainSkeletons(gaps []ToolCoverageGap, outputDir string) (int, error) {
	return toolmap.GenerateAll(gaps, outputDir) //nolint:wrapcheck // thin facade pass-through; preserve the callee's error text
}
