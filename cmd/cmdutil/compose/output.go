package compose

import (
	"fmt"

	outjson "github.com/sufield/stave/internal/adapters/output/json"
	outsarif "github.com/sufield/stave/internal/adapters/output/sarif"
	outtext "github.com/sufield/stave/internal/adapters/output/text"
	"github.com/sufield/stave/internal/cli/ui"
	appcontracts "github.com/sufield/stave/internal/core/contracts"
)

// DefaultFindingWriter is the standard implementation for finding marshalers.
func DefaultFindingWriter(format appcontracts.OutputFormat, verbose bool) (appcontracts.FindingMarshaler, error) {
	const indented = true
	switch format {
	case appcontracts.FormatText:
		return &outtext.FindingWriter{Verbose: verbose}, nil
	case appcontracts.FormatJSON:
		return outjson.NewFindingWriter(indented), nil
	case appcontracts.FormatSARIF:
		return outsarif.NewFindingWriter(), nil
	default:
		return nil, &ui.UserError{Err: fmt.Errorf("invalid --format %q (use text, json, or sarif)", format)}
	}
}
