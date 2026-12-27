package attestation

import (
	"fmt"
	"time"

	contractvalidator "github.com/sufield/stave/internal/contracts/validator"
	"github.com/sufield/stave/internal/core/asset"
	"github.com/sufield/stave/internal/core/evaluation"
	"github.com/sufield/stave/internal/core/findings"
	"github.com/sufield/stave/internal/core/kernel"
	"github.com/sufield/stave/internal/core/report"
	staveversion "github.com/sufield/stave/internal/version"
)

// SnapshotCount encapsulates a count of snapshots evaluated during attestation comparisons.
type SnapshotCount int

// Int returns the raw integer count value.
func (c SnapshotCount) Int() int {
	return int(c)
}

// CompareRequest defines the inputs for a baseline/target comparison.
type CompareRequest struct {
	BaselineFindings  []evaluation.Finding
	TargetFindings    []evaluation.Finding
	BaselineChains    []findings.CompoundFinding
	TargetChains      []findings.CompoundFinding
	BaselineSnapshots SnapshotCount
	TargetSnapshots   SnapshotCount
	SLAThreshold      time.Duration
	EvalTime          time.Time
	Sanitizer         kernel.Sanitizer
}

// CompareResult holds the comparison outcome.
type CompareResult struct {
	Attestation     *report.Attestation
	OpenCount       int
	RegressionCount int
}

// HasRegressions reports whether any regression findings were introduced.
func (cr CompareResult) HasRegressions() bool {
	return cr.RegressionCount > 0
}

// Compare runs a baseline/target finding comparison and produces an
// attestation report, as `stave diff BEFORE AFTER` prints it.
func Compare(req CompareRequest) (CompareResult, error) {
	diff := evaluation.CompareVerificationFindings(req.BaselineFindings, req.TargetFindings)

	remediated := findingsToEntries(req.Sanitizer, diff.Resolved)
	open := findingsToEntries(req.Sanitizer, diff.Remaining)
	regressions := findingsToEntries(req.Sanitizer, diff.Introduced)
	newChains := chainsOnlyIn(req.Sanitizer, req.TargetChains, req.BaselineChains)
	closedChains := chainsOnlyIn(req.Sanitizer, req.BaselineChains, req.TargetChains)

	v := report.NewAttestation(report.AttestationRequest{
		Run: report.AttestationRunInfo{
			ToolVersion:     staveversion.String,
			Offline:         true,
			EvalTime:        req.EvalTime,
			SLAThreshold:    req.SLAThreshold,
			BeforeSnapshots: req.BaselineSnapshots.Int(),
			AfterSnapshots:  req.TargetSnapshots.Int(),
		},
		Summary: report.AttestationSummary{
			PreviousViolations: len(req.BaselineFindings),
			CurrentViolations:  len(req.TargetFindings),
			Remediated:         len(remediated),
			Open:               len(open),
			Regressions:        len(regressions),
		},
		Remediated:   remediated,
		Open:         open,
		Regressions:  regressions,
		NewChains:    newChains,
		ClosedChains: closedChains,
	})

	if err := contractvalidator.ValidateAttestation(v); err != nil {
		return CompareResult{}, fmt.Errorf("validate attestation: %w", err)
	}

	return CompareResult{
		Attestation:     v,
		OpenCount:       len(open),
		RegressionCount: len(regressions) + len(newChains),
	}, nil
}

// chainsOnlyIn returns the chains in a whose finding ID is not in b. The
// ID is stable for the same chain on the same assets.
func chainsOnlyIn(san kernel.Sanitizer, a, b []findings.CompoundFinding) []report.AttestationChainEntry {
	inB := make(map[kernel.FindingID]bool, len(b))
	for i := range b {
		inB[b[i].FindingID] = true
	}
	var out []report.AttestationChainEntry
	for i := range a {
		c := &a[i]
		if inB[c.FindingID] {
			continue
		}
		assetID, findingID := c.AssetID, c.FindingID
		if san != nil && assetID != "" {
			assetID = asset.ID(san.ID(string(assetID)))
			findingID = kernel.FindingID(san.ID(string(findingID))) // a hash of the asset ID
		}
		out = append(out, report.AttestationChainEntry{FindingID: findingID, Chain: c.ChainID, AssetID: assetID, ControlsFailing: c.ControlsFailing})
		inB[c.FindingID] = true // one entry per chain finding
	}
	return out
}

// AttestationEntries is a domain collection of report.AttestationEntry items with query methods.
type AttestationEntries []report.AttestationEntry

// findingsToEntries transforms domain findings into attestation entries,
// applying sanitization if configured.
func findingsToEntries(san kernel.Sanitizer, findings []evaluation.Finding) AttestationEntries {
	if len(findings) == 0 {
		return nil
	}
	entries := make(AttestationEntries, 0, len(findings))
	for i := range findings {
		f := &findings[i]
		assetID := f.AssetID
		if san != nil {
			assetID = asset.ID(san.ID(string(assetID)))
		}
		entries = append(entries, report.AttestationEntry{
			ControlID:   f.ControlID,
			ControlName: f.ControlName,
			AssetID:     assetID,
			AssetType:   f.AssetType,
		})
	}
	return entries
}
