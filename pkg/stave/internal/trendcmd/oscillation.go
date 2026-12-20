package trendcmd

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/sufield/stave/pkg/stave/internal/cmderr"

	"github.com/sufield/stave/internal/app/oscillation"
	"github.com/sufield/stave/internal/core/asset"
	"github.com/sufield/stave/internal/core/kernel"
	"github.com/sufield/stave/internal/core/report"
)

// OscillationConfig parameterizes [ClassifyOscillation].
type OscillationConfig struct {
	HistoryDir      string
	Files           string
	MinOscillations int
	Format          string
}

// ClassifyOscillation classifies control-asset pairs into oscillation
// patterns (chronic / deploy-time / random) across the assessment history and
// renders the results (table | json). Returns the rendered bytes + load
// warnings. An unknown format wraps [InputError] (exit 2); other failures
// stay plain (exit 4). It is the library entry point behind
// `stave-grc trend oscillation`.
func ClassifyOscillation(ctx context.Context, cfg OscillationConfig) ([]byte, []string, error) {
	if cfg.HistoryDir == "" && cfg.Files == "" {
		return nil, nil, &cmderr.InputError{Err: errors.New("either --history or --files is required")}
	}
	assessments, warnings, err := loadAssessments(ctx, cfg.HistoryDir, cfg.Files)
	if err != nil {
		return nil, warnings, err
	}
	if len(assessments) < 2 {
		return nil, warnings, &cmderr.InputError{Err: fmt.Errorf("oscillation analysis requires at least 2 assessment files (found %d)", len(assessments))}
	}

	slices.SortFunc(assessments, func(a, b *report.Assessment) int {
		return a.Run.EvalTime.Compare(b.Run.EvalTime)
	})

	vals := make([]report.Assessment, len(assessments))
	for i, a := range assessments {
		vals[i] = *a
	}

	results := classifyFindingPairs(vals, cfg.MinOscillations)

	slices.SortFunc(results, func(a, b oscillation.Classification) int {
		if a.Pattern != b.Pattern {
			return cmp.Compare(a.Pattern, b.Pattern)
		}
		if a.ControlID != b.ControlID {
			return cmp.Compare(a.ControlID, b.ControlID)
		}
		return cmp.Compare(a.AssetID, b.AssetID)
	})

	var buf bytes.Buffer
	if rErr := renderOscillation(cfg.Format, &buf, results); rErr != nil {
		return nil, warnings, rErr
	}
	return buf.Bytes(), warnings, nil
}

func classifyFindingPairs(vals []report.Assessment, minOscillations int) oscillation.Classifications {
	type fkey struct{ ctl, ast string }
	pairs := make(map[fkey]struct{})
	for i := range vals {
		for j := range vals[i].Findings {
			f := &vals[i].Findings[j]
			pairs[fkey{string(f.ControlID), string(f.AssetID)}] = struct{}{}
		}
	}
	var results oscillation.Classifications
	for k := range pairs {
		c := oscillation.Classify(oscillation.Input{
			Assessments:     vals,
			ControlID:       kernel.ControlID(k.ctl),
			AssetID:         asset.ID(k.ast),
			MinOscillations: minOscillations,
		})
		if c.Pattern != "" {
			results = append(results, c)
		}
	}
	return results
}

func writeOscillationTable(w io.Writer, results oscillation.Classifications) {
	if results.IsEmpty() {
		fmt.Fprintln(w, "No oscillation patterns detected.")
		return
	}

	fmt.Fprintln(w, "OSCILLATION ANALYSIS")
	fmt.Fprintln(w, strings.Repeat("-", 90))
	fmt.Fprintf(w, "%-14s %-30s %-30s %6s %5s %s\n",
		"Pattern", "Control", "Asset", "Fail%", "Cycles", "Confidence")
	fmt.Fprintf(w, "%-14s %-30s %-30s %6s %5s %s\n",
		strings.Repeat("-", 14), strings.Repeat("-", 30), strings.Repeat("-", 30),
		strings.Repeat("-", 6), strings.Repeat("-", 5), strings.Repeat("-", 10))

	for i := range results {
		r := &results[i]
		fmt.Fprintf(w, "%-14s %-30s %-30s %5.0f%% %5d %.2f\n",
			r.Pattern, truncate(string(r.ControlID), 30), truncate(string(r.AssetID), 30),
			r.FailureRate*100, r.Cycles, r.Confidence)
	}
}

func truncate(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	return s[:limit-3] + "..."
}
