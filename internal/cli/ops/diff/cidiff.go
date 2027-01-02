package diff

import (
	"context"

	infrabaseline "github.com/sufield/stave/internal/adapters/baseline"
	"github.com/sufield/stave/internal/adapters/output"
	"github.com/sufield/stave/internal/core/ports"
	"github.com/sufield/stave/internal/core/reporting"
	"github.com/sufield/stave/internal/sanitize"
)

// CIDiffResponse is the facade re-export of reporting.CIDiffResponse.
type CIDiffResponse = reporting.CIDiffResponse

// CIDiffSummary is the facade re-export of reporting.CIDiffSummary.
type CIDiffSummary = reporting.CIDiffSummary

// BaselineFinding is the facade re-export of reporting.BaselineFinding.
type BaselineFinding = reporting.BaselineFinding

// CIDiffResult compares a current evaluation artifact against a baseline
// and returns the structured diff response. The caller is responsible for
// rendering (JSON, text, etc.) via the Renderer pattern. s masks the asset IDs
// after the comparison, and shortens the paths of both files.
func CIDiffResult(ctx context.Context, currentPath, baselinePath string, failOnNew bool, s *sanitize.Sanitizer) (*CIDiffResponse, error) {
	resp, err := reporting.CIDiff(ctx, reporting.CIDiffRequest{
		CurrentPath:  currentPath,
		BaselinePath: baselinePath,
		FailOnNew:    failOnNew,
	}, reporting.CIDiffDeps{
		CurrentLoader:  &infrabaseline.EvaluationLoader{},
		BaselineLoader: &infrabaseline.EvaluationLoader{},
		Clock:          ports.RealClock{},
	})
	if err != nil {
		return nil, err //nolint:wrapcheck // names the file.
	}
	resp.CurrentEvaluation = s.Path(resp.CurrentEvaluation)
	resp.BaselineEvaluation = s.Path(resp.BaselineEvaluation)
	if s.MasksNames() {
		output.SanitizeComparison(s, resp.NewFindings, resp.ResolvedFindings, resp.UnchangedFindings, resp.NotSeenFindings, resp.UndecidedFindings)
	}
	return &resp, nil
}
