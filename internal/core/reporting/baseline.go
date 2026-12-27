package reporting

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/sufield/stave/internal/core/evaluation"
	"github.com/sufield/stave/internal/core/ports"
)

// EvaluationLoaderPort loads evaluation findings from a file.
type EvaluationLoaderPort interface {
	LoadFindings(ctx context.Context, path string) ([]BaselineFinding, error)
}

// BaselineLoaderPort loads a saved baseline from a file.
type BaselineLoaderPort interface {
	// LoadBaseline returns the baseline's findings and whether the baseline
	// records compound findings (false for baselines saved before it did).
	LoadBaseline(ctx context.Context, path string) (findings []BaselineFinding, recordsCompound bool, err error)
}

// BaselineWriterPort writes a baseline snapshot to a file.
type BaselineWriterPort interface {
	WriteBaseline(ctx context.Context, path string, findings []BaselineFinding, createdAt time.Time, sourcePath string) error
}

// BaselineSaveDeps represents a baselinesavedeps value.
type BaselineSaveDeps struct {
	Loader EvaluationLoaderPort
	Writer BaselineWriterPort
	Clock  ports.Clock
}

// BaselineCheckDeps represents a baselinecheckdeps value.
type BaselineCheckDeps struct {
	EvalLoader     EvaluationLoaderPort
	BaselineLoader BaselineLoaderPort
	Clock          ports.Clock
}

// BaselineSave captures current evaluation findings as a baseline snapshot.
func BaselineSave(ctx context.Context, req BaselineSaveRequest, deps BaselineSaveDeps) (BaselineSaveResponse, error) {
	if err := ctx.Err(); err != nil {
		return BaselineSaveResponse{}, fmt.Errorf("baseline_save: %w", err)
	}

	findings, err := deps.Loader.LoadFindings(ctx, req.EvaluationPath)
	if err != nil {
		return BaselineSaveResponse{}, fmt.Errorf("baseline_save: load evaluation %s: %w", req.EvaluationPath, err)
	}

	if ctxErr := ctx.Err(); ctxErr != nil {
		return BaselineSaveResponse{}, fmt.Errorf("baseline_save: %w", ctxErr)
	}

	now := deps.Clock.Now()
	if req.EvalTime != nil {
		now = *req.EvalTime
	}
	createdAt := now.UTC()

	if err := deps.Writer.WriteBaseline(ctx, req.OutputPath, findings, createdAt, req.EvaluationPath); err != nil {
		return BaselineSaveResponse{}, fmt.Errorf("baseline_save: write %s: %w", req.OutputPath, err)
	}

	return BaselineSaveResponse{
		OutputPath:    req.OutputPath,
		FindingsCount: len(findings),
		CreatedAt:     createdAt,
	}, nil
}

// BaselineCheck compares current evaluation findings against a saved baseline.
func BaselineCheck(ctx context.Context, req BaselineCheckRequest, deps BaselineCheckDeps) (BaselineCheckResponse, error) {
	if err := ctx.Err(); err != nil {
		return BaselineCheckResponse{}, fmt.Errorf("baseline_check: %w", err)
	}

	current, err := deps.EvalLoader.LoadFindings(ctx, req.EvaluationPath)
	if err != nil {
		return BaselineCheckResponse{}, fmt.Errorf("baseline_check: load evaluation %s: %w", req.EvaluationPath, err)
	}

	if ctxErr := ctx.Err(); ctxErr != nil {
		return BaselineCheckResponse{}, fmt.Errorf("baseline_check: %w", ctxErr)
	}

	baseline, recordsCompound, err := deps.BaselineLoader.LoadBaseline(ctx, req.BaselinePath)
	if err != nil {
		return BaselineCheckResponse{}, fmt.Errorf("baseline_check: load baseline %s: %w", req.BaselinePath, err)
	}

	newFindings, resolved, unchanged := compareFindings(baseline, current)

	return BaselineCheckResponse{
		Note:         OldBaselineNote(baseline, recordsCompound, newFindings),
		BaselineFile: req.BaselinePath,
		Evaluation:   req.EvaluationPath,
		CheckedAt:    deps.Clock.Now().UTC(),
		Summary: BaselineCheckSummary{
			BaselineFindings:  len(baseline),
			CurrentFindings:   len(current),
			NewFindings:       len(newFindings),
			ResolvedFindings:  len(resolved),
			UnchangedFindings: len(unchanged),
		},
		NewFindings:       newFindings,
		ResolvedFindings:  resolved,
		UnchangedFindings: unchanged,
		HasNew:            len(newFindings) > 0,
	}, nil
}

// CIDiffDeps groups the port interfaces for the CI diff use case.
type CIDiffDeps struct {
	CurrentLoader  EvaluationLoaderPort
	BaselineLoader EvaluationLoaderPort
	Clock          ports.Clock
}

// CIDiff compares two evaluation artifacts and identifies new and resolved findings.
func CIDiff(ctx context.Context, req CIDiffRequest, deps CIDiffDeps) (CIDiffResponse, error) {
	if err := ctx.Err(); err != nil {
		return CIDiffResponse{}, fmt.Errorf("ci_diff: %w", err)
	}

	current, err := deps.CurrentLoader.LoadFindings(ctx, req.CurrentPath)
	if err != nil {
		return CIDiffResponse{}, fmt.Errorf("ci_diff: load current %s: %w", req.CurrentPath, err)
	}

	if ctxErr := ctx.Err(); ctxErr != nil {
		return CIDiffResponse{}, fmt.Errorf("ci_diff: %w", ctxErr)
	}

	baseline, err := deps.BaselineLoader.LoadFindings(ctx, req.BaselinePath)
	if err != nil {
		return CIDiffResponse{}, fmt.Errorf("ci_diff: load baseline %s: %w", req.BaselinePath, err)
	}

	newFindings, resolved, unchanged := compareFindings(baseline, current)

	return CIDiffResponse{
		CurrentEvaluation:  req.CurrentPath,
		BaselineEvaluation: req.BaselinePath,
		ComparedAt:         deps.Clock.Now().UTC(),
		Summary: CIDiffSummary{
			BaselineFindings:  len(baseline),
			CurrentFindings:   len(current),
			NewFindings:       len(newFindings),
			ResolvedFindings:  len(resolved),
			UnchangedFindings: len(unchanged),
		},
		NewFindings:       newFindings,
		ResolvedFindings:  resolved,
		UnchangedFindings: unchanged,
		HasNew:            len(newFindings) > 0,
	}, nil
}

// compareFindings identifies new, resolved, and unchanged findings between a
// baseline and current set. Returns a 3-way diff using string-typed DTOs for
// the reporting/CI display path. The domain-level baseline comparison
// (evaluation.CompareBaseline) uses typed kernel IDs and returns only 2-way
// (New, Resolved) — these are intentionally separate implementations.
func compareFindings(baseline, current []BaselineFinding) (newFindings, resolved, unchanged []BaselineFinding) {
	type key struct {
		ControlID string
		AssetID   string
		AssetType string
		FindingID string
	}
	keyOf := func(f BaselineFinding) key {
		if f.FindingID != "" {
			return key{FindingID: f.FindingID}
		}
		return key{f.ControlID, f.AssetID, f.AssetType, ""}
	}

	baseMap := make(map[key]BaselineFinding, len(baseline))
	for _, f := range baseline {
		baseMap[keyOf(f)] = f
	}

	curMap := make(map[key]BaselineFinding, len(current))
	for _, f := range current {
		curMap[keyOf(f)] = f
	}

	newFindings = make([]BaselineFinding, 0)
	unchanged = make([]BaselineFinding, 0)
	for k, f := range curMap {
		if _, exists := baseMap[k]; !exists {
			newFindings = append(newFindings, f)
		} else {
			unchanged = append(unchanged, f)
		}
	}
	slices.SortFunc(newFindings, compareBaselineFindings)
	slices.SortFunc(unchanged, compareBaselineFindings)

	resolved = make([]BaselineFinding, 0)
	for k, f := range baseMap {
		if _, exists := curMap[k]; !exists {
			resolved = append(resolved, f)
		}
	}
	slices.SortFunc(resolved, compareBaselineFindings)

	return newFindings, resolved, unchanged
}

// compareBaselineFindings provides deterministic ordering: chains first (they have
// no ControlID) by name, then controls by ID, each by AssetID.
func compareBaselineFindings(a, b BaselineFinding) int {
	return cmp.Or(
		cmp.Compare(a.ControlID, b.ControlID),
		cmp.Compare(a.Chain, b.Chain),
		cmp.Compare(a.AssetID, b.AssetID),
		cmp.Compare(a.FindingID, b.FindingID),
	)
}

// --- Baseline Types ---

// BaselineSaveRequest represents a baselinesaverequest value.
type BaselineSaveRequest struct {
	EvaluationPath string     `json:"evaluation_path"`
	OutputPath     string     `json:"output_path"`
	EvalTime       *time.Time `json:"eval_time,omitempty"`
	Sanitize       bool       `json:"sanitize,omitempty"`
	Force          bool       `json:"force,omitempty"`
}

// BaselineSaveResponse represents a baselinesaveresponse value.
type BaselineSaveResponse struct {
	OutputPath    string    `json:"output_path"`
	FindingsCount int       `json:"findings_count"`
	CreatedAt     time.Time `json:"created_at"`
}

// BaselineCheckRequest represents a baselinecheckrequest value.
type BaselineCheckRequest struct {
	EvaluationPath string `json:"evaluation_path"`
	BaselinePath   string `json:"baseline_path"`
	FailOnNew      bool   `json:"fail_on_new"`
	Sanitize       bool   `json:"sanitize,omitempty"`
}

// BaselineCheckResponse represents a baselinecheckresponse value.
type BaselineCheckResponse struct {
	BaselineFile      string               `json:"baseline_file"`
	Evaluation        string               `json:"evaluation"`
	CheckedAt         time.Time            `json:"checked_at"`
	Summary           BaselineCheckSummary `json:"summary"`
	NewFindings       []BaselineFinding    `json:"new"`
	ResolvedFindings  []BaselineFinding    `json:"resolved"`
	UnchangedFindings []BaselineFinding    `json:"unchanged"`
	HasNew            bool                 `json:"has_new"`
	Note              string               `json:"note,omitempty"`
}

// BaselineCheckSummary represents a baselinechecksummary value.
type BaselineCheckSummary struct {
	BaselineFindings  int `json:"baseline_findings"`
	CurrentFindings   int `json:"current_findings"`
	NewFindings       int `json:"new_findings"`
	ResolvedFindings  int `json:"resolved_findings"`
	UnchangedFindings int `json:"unchanged_findings"`
}

// BaselineFinding represents a baselinefinding value.
type BaselineFinding struct {
	ControlID   string `json:"control_id,omitempty"`
	ControlName string `json:"control_name,omitempty"`
	AssetID     string `json:"asset_id"`
	AssetType   string `json:"asset_type,omitempty"`
	// FindingID identifies a compound (chain) finding; Chain names its chain.
	FindingID string `json:"finding_id,omitempty"`
	Chain     string `json:"chain,omitempty"`
	// ChainDescription is for text output only.
	ChainDescription string `json:"-"`
}

// OldBaselineNote explains why compound findings count as new against a
// baseline saved before baselines recorded them (see [evaluation.OldBaselineNote]).
func OldBaselineNote(baseline []BaselineFinding, recordsCompound bool, newFindings []BaselineFinding) string {
	records := recordsCompound || slices.ContainsFunc(baseline, func(b BaselineFinding) bool { return b.FindingID != "" })
	newCompound := 0
	for _, f := range newFindings {
		if f.FindingID != "" {
			newCompound++
		}
	}
	return evaluation.OldBaselineNote(records, newCompound)
}
