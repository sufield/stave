package ci

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"

	artifact "github.com/sufield/stave/internal/adapters/artifacts"
	infrabaseline "github.com/sufield/stave/internal/adapters/baseline"
	"github.com/sufield/stave/internal/adapters/output"
	infragate "github.com/sufield/stave/internal/app/gate"
	"github.com/sufield/stave/internal/cli/ui"
	"github.com/sufield/stave/internal/core/contracts"
	"github.com/sufield/stave/internal/core/ports"
	"github.com/sufield/stave/internal/core/reporting"
	"github.com/sufield/stave/internal/platform/fileout"
	"github.com/sufield/stave/internal/platform/fsutil"
	"github.com/sufield/stave/internal/sanitize"
	"github.com/sufield/stave/internal/util/jsonutil"
)

// BaselineSave captures the findings in an evaluation artifact as a
// baseline file at outputPath and returns the human-readable confirmation
// line. It is the library entry point behind `stave ci baseline save`.
// A file that can't be read or written is an input error (exit 2).
func BaselineSave(ctx context.Context, evaluationPath, outputPath string, overwrite, allowSymlink bool) ([]byte, error) {
	target := outputPath
	if allowSymlink { // replace the file that a link points to, not the link
		if linked, err := filepath.EvalSymlinks(outputPath); err == nil {
			target = linked
		}
	}
	if info, err := os.Stat(target); err == nil {
		switch {
		case info.IsDir():
			return nil, contracts.NewFileError("write baseline file", outputPath, syscall.EISDIR)
		case !overwrite:
			return nil, contracts.NewFixableError(fmt.Errorf("baseline file %s already exists", outputPath),
				"Pass --force to replace it, or give another path to --out.", "")
		}
	}
	writer, err := infrabaseline.NewWriter(func(path string) (*os.File, error) {
		if overwrite {
			// The writer renames the temporary file over path.
			if !allowSymlink {
				if err := fsutil.CheckSymlinkSafety(path); err != nil {
					return nil, err //nolint:wrapcheck // names the path and the flag
				}
			}
			path += ".tmp-" + rand.Text()
		}
		return fileout.OpenOutputFile(path, fileout.FileOptions{DirPerms: 0o755, AllowSymlinks: allowSymlink})
	})
	if err != nil {
		return nil, fmt.Errorf("wire baseline writer: %w", err)
	}

	resp, err := reporting.BaselineSave(ctx, reporting.BaselineSaveRequest{
		EvaluationPath: evaluationPath,
		OutputPath:     target,
	}, reporting.BaselineSaveDeps{
		Loader: &infrabaseline.EvaluationLoader{},
		Writer: writer,
		Clock:  ports.RealClock{},
	})
	if err != nil {
		return nil, err //nolint:wrapcheck // names the file.
	}

	return fmt.Appendf(nil, "Saved baseline: %s (findings=%d)\n", outputPath, resp.FindingsCount), nil
}

// BaselineCheck compares the findings in an evaluation artifact against a
// saved baseline and renders the new/resolved report as indented JSON. It
// returns the rendered bytes and the verdict, which is an exit code (see
// ComparisonVerdict) and nil when failOnNew is off. A file that
// can't be read is an input error (exit 2). It is the library entry point behind
// `stave ci baseline check`.
func BaselineCheck(ctx context.Context, evaluationPath, baselinePath string, failOnNew bool, s *sanitize.Sanitizer) (out []byte, verdict, err error) {
	resp, err := reporting.BaselineCheck(ctx, reporting.BaselineCheckRequest{
		EvaluationPath: evaluationPath,
		BaselinePath:   baselinePath,
		FailOnNew:      failOnNew,
	}, reporting.BaselineCheckDeps{
		EvalLoader:     &infrabaseline.EvaluationLoader{},
		BaselineLoader: &infrabaseline.Loader{},
		Clock:          ports.RealClock{},
	})
	if err != nil {
		return nil, nil, err //nolint:wrapcheck // names the file.
	}

	resp.Evaluation, resp.BaselineFile = s.Path(resp.Evaluation), s.Path(resp.BaselineFile)
	if s.MasksNames() {
		output.SanitizeComparison(s, resp.NewFindings, resp.ResolvedFindings, resp.UnchangedFindings, resp.NotSeenFindings, resp.UndecidedFindings)
	}

	var buf bytes.Buffer
	if err = jsonutil.WriteIndented(&buf, resp); err != nil {
		return nil, nil, fmt.Errorf("write output: %w", err)
	}
	if failOnNew {
		verdict, err = ComparisonVerdict(ctx, evaluationPath, resp.HasNew, len(resp.NotSeenFindings), len(resp.UndecidedFindings))
	}
	return buf.Bytes(), verdict, err
}

// UnprovenError is the verdict of a comparison with no new findings that still
// proves nothing about some of them (exit 5).
type UnprovenError struct{ NotSeen, Undecided, Indeterminate int }

func (e *UnprovenError) Error() string {
	return fmt.Sprintf("No new findings, but safety is not proven: %d not seen, %d undecided, %d indeterminate results in the evaluation.",
		e.NotSeen, e.Undecided, e.Indeterminate)
}

// Unwrap gives it the exit code of a run without a verdict.
func (e *UnprovenError) Unwrap() error { return ui.ErrIndeterminateOnly }

// ComparisonVerdict is the exit rule for comparing two sets of findings, shared
// by `stave ci baseline check` and `stave diff` on two evaluation files: new
// findings first, then what the new evaluation can't tell, else nil.
func ComparisonVerdict(ctx context.Context, evaluationPath string, hasNew bool, notSeen, undecided int) (verdict, err error) {
	if hasNew {
		return ui.ErrViolationsFound, nil
	}
	indeterminate, err := evaluationIndeterminateCount(ctx, evaluationPath)
	if err != nil {
		return nil, err
	}
	if notSeen+undecided+indeterminate > 0 {
		return &UnprovenError{notSeen, undecided, indeterminate}, nil
	}
	return nil, nil
}

// BaselineWarnResolved parses the check output and emits a warning
// to w if any baseline findings were resolved (disappeared). This
// is opt-in via --warn-on-resolved because disappearing findings
// may indicate data loss rather than remediation.
func BaselineWarnResolved(w io.Writer, checkOutput []byte) {
	var resp struct {
		Summary struct {
			ResolvedFindings int `json:"resolved_findings"`
			NotSeenFindings  int `json:"not_seen_findings"`
		} `json:"summary"`
	}
	if err := json.Unmarshal(checkOutput, &resp); err != nil {
		return
	}
	if resp.Summary.ResolvedFindings > 0 {
		fmt.Fprintf(w, "warning: %d baseline finding(s) resolved — verify this reflects remediation, not data loss\n",
			resp.Summary.ResolvedFindings)
	}
	if resp.Summary.NotSeenFindings > 0 {
		fmt.Fprintf(w, "warning: %d baseline finding(s) not seen — the asset is missing from the newest snapshot, which is no proof of a fix\n",
			resp.Summary.NotSeenFindings)
	}
}

// evaluationIndeterminateCount returns how many results in an
// evaluation artifact are indeterminate (data missing, safety not
// proven), using the same count as the CI gate. The file is schema-validated.
func evaluationIndeterminateCount(ctx context.Context, evaluationPath string) (int, error) {
	counter, err := infragate.NewFindingsCounter(artifact.NewStrictLoader().Evaluation)
	if err != nil {
		return 0, fmt.Errorf("wire indeterminate counter: %w", err)
	}
	n, err := counter.CountIndeterminate(ctx, evaluationPath)
	if err != nil {
		return 0, fmt.Errorf("count indeterminate results: %w", err)
	}
	return n, nil
}
