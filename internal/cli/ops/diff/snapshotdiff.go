package diff

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/sufield/stave/internal/adapters/observations"
	"github.com/sufield/stave/internal/app/snapshotdiff"
	"github.com/sufield/stave/internal/core/diff"
	"github.com/sufield/stave/internal/sanitize"
	"github.com/sufield/stave/pkg/stave"
)

// DiffSnapshotBundles compares the latest snapshot in each of two
// observation bundle files (by bundle order) and renders the structured
// diff — per-property changes plus added/removed assets — in the
// requested format ("json", or "table"/"" for the text table). A load failure or an empty
// bundle wraps [ErrInvalidInput]. It is the library entry point behind
// `stave diff` (snapshot mode).
func DiffSnapshotBundles(beforePath, afterPath, format string, sanitizeIDs bool) ([]byte, error) {
	beforeSnaps, err := observations.LoadFile(beforePath)
	if err != nil {
		return nil, fmt.Errorf("load before snapshot: %w: %w", err, stave.ErrInvalidInput)
	}
	if len(beforeSnaps) == 0 {
		return nil, fmt.Errorf("before snapshot %s has no snapshots: %w", beforePath, stave.ErrInvalidInput)
	}

	afterSnaps, err := observations.LoadFile(afterPath)
	if err != nil {
		return nil, fmt.Errorf("load after snapshot: %w: %w", err, stave.ErrInvalidInput)
	}
	if len(afterSnaps) == 0 {
		return nil, fmt.Errorf("after snapshot %s has no snapshots: %w", afterPath, stave.ErrInvalidInput)
	}

	// Use the latest snapshot from each bundle.
	before := beforeSnaps[len(beforeSnaps)-1]
	after := afterSnaps[len(afterSnaps)-1]

	result := snapshotdiff.Diff(before, after)
	if sanitizeIDs {
		s := sanitize.Policy{SanitizeIDs: true}.NewSanitizer()
		s.AddNames(before, after)
		result.Sanitize(s)
	}

	var buf bytes.Buffer
	if format == "json" {
		enc := json.NewEncoder(&buf)
		enc.SetIndent("", "  ")
		if err := enc.Encode(result); err != nil {
			return nil, fmt.Errorf("render snapshot diff: %w", err)
		}
	} else {
		writeSnapshotDiffText(&buf, result)
	}
	return buf.Bytes(), nil
}

// writeSnapshotDiffText writes the human-readable snapshot diff summary.
func writeSnapshotDiffText(w io.Writer, r *snapshotdiff.DiffResult) {
	fmt.Fprintln(w, "SNAPSHOT DIFF")
	fmt.Fprintf(w, "Before: %s  (%d assets)\n",
		r.BeforeTime.Format("2006-01-02T15:04:05Z"), r.BeforeAssets)
	fmt.Fprintf(w, "After:  %s  (%d assets)\n\n",
		r.AfterTime.Format("2006-01-02T15:04:05Z"), r.AfterAssets)

	if r.HasPropertyChanges() {
		writePropertyChanges(w, r.PropertyChanges)
	}

	if r.HasNewAssets() {
		fmt.Fprintf(w, "NEW ASSETS (%d)\n", len(r.NewAssets))
		for i := range r.NewAssets {
			a := &r.NewAssets[i]
			fmt.Fprintf(w, "  %s\n", a.AssetID)
			fmt.Fprintf(w, "    asset_type: %s\n", a.AssetType)
		}
		fmt.Fprintln(w)
	}

	if r.HasRemovedAssets() {
		fmt.Fprintf(w, "REMOVED ASSETS (%d)\n", len(r.RemovedAssets))
		for i := range r.RemovedAssets {
			a := &r.RemovedAssets[i]
			fmt.Fprintf(w, "  %s  (%s)\n", a.AssetID, a.AssetType)
		}
		fmt.Fprintln(w)
	}

	if !r.HasDifferences() {
		fmt.Fprintln(w, "No differences found.")
		return
	}

	if r.ScopeWarning != nil {
		fmt.Fprintf(w, "WARNING: %s\n\n", r.ScopeWarning.Message)
	}

	// Risk summary.
	if r.RiskSummary.HasRiskChanges() {
		fmt.Fprintln(w, "RISK SUMMARY")
		fmt.Fprintln(w, strings.Repeat("─", 55))
		fmt.Fprintf(w, "  Risk-increasing changes: %d\n", r.RiskSummary.Increasing)
		fmt.Fprintf(w, "  Risk-decreasing changes: %d\n", r.RiskSummary.Decreasing)
		fmt.Fprintf(w, "  Neutral changes:         %d\n", r.RiskSummary.Neutral)
		fmt.Fprintln(w)
	}
}

func writePropertyChanges(w io.Writer, changes snapshotdiff.PropertyChanges) {
	fmt.Fprintf(w, "PROPERTY CHANGES (%d)\n", changes.Len())
	fmt.Fprintln(w, strings.Repeat("─", 55))
	currentAsset := ""
	for i := range changes {
		c := &changes[i]
		if string(c.AssetID) != currentAsset {
			currentAsset = string(c.AssetID)
			fmt.Fprintf(w, "  %s\n", c.AssetID)
		}
		riskTag := ""
		switch c.RiskDirection {
		case diff.RiskIncreasing:
			riskTag = " [RISK+]"
		case diff.RiskDecreasing:
			riskTag = " [RISK-]"
		}
		fmt.Fprintf(w, "    %s:%s\n", c.Property, riskTag)
		fmt.Fprintf(w, "      before: %v\n", c.Before)
		fmt.Fprintf(w, "      after:  %v\n", c.After)
	}
	fmt.Fprintln(w)
}
