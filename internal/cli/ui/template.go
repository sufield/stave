package ui

import (
	"bytes"
	"fmt"
	"io"

	"github.com/sufield/stave/internal/core/contracts"
	"github.com/sufield/stave/internal/platform/tplutil"
)

// ExecuteTemplate renders a template string against data using a
// restricted text/template engine. Delegates to tplutil.Execute.
func ExecuteTemplate(w io.Writer, tmplStr string, data any) error {
	var out bytes.Buffer
	if err := tplutil.Execute(&out, tmplStr, data); err != nil {
		return contracts.NewFixableError(fmt.Errorf("--template: %w", err),
			"Correct the template. `--format json` shows the fields that it can use.", "")
	}
	if _, err := out.WriteTo(w); err != nil {
		return fmt.Errorf("write output: %w", err)
	}
	return nil
}
