package apply

import (
	"context"

	"github.com/sufield/stave/internal/facade/validatecmd"
)

// ValidateProjectRequest is the parsed input for project validation.
type ValidateProjectRequest = validatecmd.Request

// ValidateProjectResult is the rendered outcome of validation.
type ValidateProjectResult = validatecmd.Result

// LabelFunc formats a severity label for text output (backed by
// ui.SeverityLabel command-side, since pkg/stave cannot import cli/ui).
type LabelFunc = validatecmd.LabelFunc

// TemplateFunc renders a report through a template file (backed by
// ui.ExecuteTemplate command-side).
type TemplateFunc = validatecmd.TemplateFunc

// ValidateProject runs full project validation — the default `stave lint`
// path: parse params, validate controls + observations against the builtin
// catalog fallback, fold in unknown-pack diagnostics, render to bytes, and
// apply the optional --assert-recent staleness assertion. label/tmpl inject
// the cli/ui-bound formatting.
func ValidateProject(
	ctx context.Context,
	req ValidateProjectRequest,
	label LabelFunc,
	tmpl TemplateFunc,
) (ValidateProjectResult, error) {
	return validatecmd.Run(ctx, req, label, tmpl) //nolint:wrapcheck // engine already wraps; preserve exit-code sentinels (ErrValidationFailed/Warnings).
}

// ValidateContent validates a single document (the `stave lint --in`
// path). kind is the canonical kind string resolved command-side, or "" for
// auto-detection. source names the input in findings.
// ValidateControlsDir lints every control file in dir without observations.
func ValidateControlsDir(ctx context.Context, dir string, strict bool, format, template string, fixHints, showAll bool, label LabelFunc, tmpl TemplateFunc) (ValidateProjectResult, error) {
	return validatecmd.ValidateControlsDir(ctx, dir, strict, format, template, fixHints, showAll, label, tmpl) //nolint:wrapcheck // engine already wraps; preserve exit-code sentinels.
}

func ValidateContent(
	data []byte,
	source string,
	kind, schemaVersion string,
	strict bool,
	format, template string,
	fixHints, showAll bool,
	controlsDir, observationsDir string,
	label LabelFunc,
	tmpl TemplateFunc,
) (ValidateProjectResult, error) {
	return validatecmd.ValidateContent(data, source, kind, schemaVersion, strict, format, template, fixHints, showAll, controlsDir, observationsDir, label, tmpl) //nolint:wrapcheck // engine already wraps; preserve exit-code sentinels.
}
