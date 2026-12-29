package applycmd

import (
	"fmt"

	outjson "github.com/sufield/stave/internal/adapters/output/json"
	outsarif "github.com/sufield/stave/internal/adapters/output/sarif"
	outtext "github.com/sufield/stave/internal/adapters/output/text"
	"github.com/sufield/stave/internal/core/asset"
	appcontracts "github.com/sufield/stave/internal/core/contracts"
	policy "github.com/sufield/stave/internal/core/controldef"
)

// buildFindingWriter replicates cmd/cmdutil/compose.DefaultFindingWriter
// (which stays command-side for other callers).
func buildFindingWriter(format string, verbose bool, showAllIndeterminate bool, controls []policy.ControlDefinition, snapshots []asset.Snapshot) (appcontracts.FindingMarshaler, error) {
	switch appcontracts.OutputFormat(format) {
	case appcontracts.FormatText:
		return &outtext.FindingWriter{Verbose: verbose, ShowAllIndeterminate: showAllIndeterminate, Controls: controls, Snapshots: snapshots}, nil
	case appcontracts.FormatJSON:
		return outjson.NewFindingWriter(true), nil
	case appcontracts.FormatSARIF:
		return outsarif.NewFindingWriter(), nil
	default:
		return nil, fmt.Errorf("invalid --format %q (use text, json, or sarif): %w", format, ErrInvalidInput)
	}
}
