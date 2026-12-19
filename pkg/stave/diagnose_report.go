package stave

import (
	"context"
	"io"

	reportrender "github.com/sufield/stave/internal/adapters/output/report"
	corereport "github.com/sufield/stave/internal/core/report"
	"github.com/sufield/stave/internal/core/reporting"
	"github.com/sufield/stave/internal/version"
)

// Version is the Stave engine version string.
func Version() string { return version.String }

type (
	// EvaluationDocument is a decoded evaluation output artifact
	// (the JSON written by `stave apply`).
	EvaluationDocument = corereport.Assessment
	// EvaluationReportRequest configures [LoadEvaluationReport].
	EvaluationReportRequest = reporting.ReportRequest
	// EvaluationReportDeps carries the evaluation loader used by
	// [LoadEvaluationReport].
	EvaluationReportDeps = reporting.ReportDeps
	// EvaluationReportResponse holds the loaded evaluation document.
	EvaluationReportResponse = reporting.ReportResponse
	// EvaluationTextOptions configures [RenderEvaluationText].
	EvaluationTextOptions = reportrender.RenderTextOptions
)

// LoadEvaluationReport loads the evaluation artifact named in req.
func LoadEvaluationReport(ctx context.Context, req EvaluationReportRequest, deps EvaluationReportDeps) (EvaluationReportResponse, error) {
	return reporting.Report(ctx, req, deps) //nolint:wrapcheck // thin facade pass-through; preserve the callee's error text
}

// RenderEvaluationJSON writes eval as a JSON report stamped with toolVersion.
func RenderEvaluationJSON(eval EvaluationDocument, toolVersion string, w io.Writer) error {
	return reportrender.RenderJSON(eval, toolVersion, w) //nolint:wrapcheck // thin facade pass-through; preserve the callee's error text
}

// RenderEvaluationText writes eval as a text report using a Go template.
func RenderEvaluationText(eval EvaluationDocument, opts EvaluationTextOptions) error {
	return reportrender.RenderText(eval, opts) //nolint:wrapcheck // thin facade pass-through; preserve the callee's error text
}
