package applycmd

import (
	"fmt"

	outjson "github.com/sufield/stave/internal/adapters/output/json"
	outsarif "github.com/sufield/stave/internal/adapters/output/sarif"
	outtext "github.com/sufield/stave/internal/adapters/output/text"
	appcontracts "github.com/sufield/stave/internal/core/contracts"
)

// buildFindingWriter replicates cmd/cmdutil/compose.DefaultFindingWriter
// (which stays command-side for other callers).
func buildFindingWriter(format string, verbose bool, showAllIndeterminate bool) (appcontracts.FindingMarshaler, error) {
	switch appcontracts.OutputFormat(format) {
	case appcontracts.FormatText:
		return &outtext.FindingWriter{Verbose: verbose, ShowAllIndeterminate: showAllIndeterminate}, nil
	case appcontracts.FormatJSON:
		return outjson.NewFindingWriter(true), nil
	case appcontracts.FormatSARIF:
		return outsarif.NewFindingWriter(), nil
	default:
		return nil, fmt.Errorf("invalid --format %q (use text, json, or sarif): %w", format, ErrInvalidInput)
	}
}
