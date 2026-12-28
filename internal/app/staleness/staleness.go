// Package staleness detects observation collection gaps by comparing
// the most recent snapshot timestamp against a freshness threshold.
// Produces a COLLECTION_STALENESS finding when data is too old.
package staleness

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/sufield/stave/internal/core/asset"
	appcontracts "github.com/sufield/stave/internal/core/contracts"
	"github.com/sufield/stave/internal/core/kernel"
)

// StalenessHours encapsulates an observation staleness duration in hours.
type StalenessHours float64

// Value returns the raw float64 hours value.
func (sh StalenessHours) Value() float64 {
	return float64(sh)
}

// Result holds the staleness check outcome.
type Result struct {
	MostRecent   time.Time      `json:"most_recent_snapshot"`
	Staleness    time.Duration  `json:"-"`
	Threshold    time.Duration  `json:"-"`
	Gap          time.Duration  `json:"-"`
	StalenessHrs StalenessHours `json:"staleness_hours"`
	ThresholdHrs StalenessHours `json:"threshold_hours"`
	GapHrs       StalenessHours `json:"gap_hours"`
	Stale        bool           `json:"stale"`
	Message      string         `json:"message"`
}

// IsStale reports whether the staleness check detected stale observations.
func (r *Result) IsStale() bool {
	return r != nil && r.Stale
}

// Check compares the most recent snapshot against the threshold.
func Check(snapshots asset.Snapshots, threshold time.Duration, now time.Time) *Result {
	if len(snapshots) == 0 {
		return &Result{
			Threshold:    threshold,
			ThresholdHrs: StalenessHours(threshold.Hours()),
			Stale:        true,
			Message:      "no snapshots found",
		}
	}

	mostRecent := snapshots[0].CapturedAt
	for _, snap := range snapshots[1:] {
		if snap.CapturedAt.After(mostRecent) {
			mostRecent = snap.CapturedAt
		}
	}

	if mostRecent.IsZero() {
		return &Result{
			Threshold:    threshold,
			ThresholdHrs: StalenessHours(threshold.Hours()),
			Stale:        true,
			Message:      "snapshot capture timestamp missing or zero",
		}
	}

	age := now.Sub(mostRecent)
	stale := age > threshold

	r := &Result{
		MostRecent:   mostRecent,
		Staleness:    age,
		Threshold:    threshold,
		StalenessHrs: StalenessHours(age.Hours()),
		ThresholdHrs: StalenessHours(threshold.Hours()),
		Stale:        stale,
	}

	if stale {
		gap := age - threshold
		r.Gap = gap
		r.GapHrs = StalenessHours(gap.Hours())
		r.Message = fmt.Sprintf("observation staleness threshold exceeded: most recent snapshot %s (%.0f hours ago), threshold %.0fh",
			mostRecent.Format(time.RFC3339), age.Hours(), threshold.Hours())
	}

	return r
}

// RequireRecent checks the newest snapshot of each collector, so that one
// fresh file does not hide a collector that stopped. The error names every
// collector whose newest snapshot is older than threshold.
func RequireRecent(snapshots asset.Snapshots, threshold time.Duration, now time.Time) error {
	groups := snapshots.NewestPerCollector()
	if len(groups) == 0 {
		return fmt.Errorf("%s: %w", Check(nil, threshold, now).Message, appcontracts.ErrInvalidInput)
	}
	message := func(name func(asset.Collector) string) string {
		var old []string
		for _, newest := range groups {
			if r := Check(newest, threshold, now); r.Stale {
				old = append(old, fmt.Sprintf("%s (newest %s, %.0f hours ago)", name(newest[0].Collector()), r.MostRecent.Format(time.RFC3339), r.StalenessHrs))
			}
		}
		if len(old) == 0 {
			return ""
		}
		return fmt.Sprintf("snapshots older than --assert-recent %s: %s", kernel.FormatDuration(threshold), strings.Join(old, "; "))
	}
	msg := message(asset.Collector.String)
	if msg == "" {
		return nil
	}
	return &appcontracts.FixableError{
		Err:    errors.New(msg),
		Fix:    "Collect again with each collector named above, remove the files of one you no longer use, or allow more time with --assert-recent.",
		Reason: "Stave would judge the resources in these files as they were then, and could miss a later change.",
		Sanitized: func(s kernel.Sanitizer) string {
			return message(func(c asset.Collector) string {
				if c.CollectedBy != "" {
					c.CollectedBy = s.Value(c.CollectedBy)
				}
				return c.String()
			})
		},
	}
}
