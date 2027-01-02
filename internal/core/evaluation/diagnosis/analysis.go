package diagnosis

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/sufield/stave/internal/core/asset"
	"github.com/sufield/stave/internal/core/kernel"
	"github.com/sufield/stave/internal/core/predicate"
)

const (
	topFindingLimit = 3

	msgNoPredicateMatches     = "No resources matched any unsafe_predicate"
	msgMatchesUnderThreshold  = "Matches exist but under threshold"
	msgAssetsResetBeforeMax   = "Assets became safe before exceeding threshold"
	msgSkewedEvaluationTime   = "Evaluation time before latest snapshot"
	msgContinuousUnsafeStreak = "Violation due to continuous unsafe streak"
)

type controlStat struct {
	maxStreak       time.Duration
	matchedAssetIDs map[asset.ID]struct{}
}

// session encapsulates the state required to diagnose a specific evaluation run.
type session struct {
	input       Input
	stats       map[kernel.ControlID]controlStat
	totalAssets int
}

func newSession(input Input, totalAssets int) *session {
	return &session{
		input:       input,
		stats:       computeStats(input),
		totalAssets: totalAssets,
	}
}

// diagnoseMissingFindings determines why zero violations were detected.
func (s *session) diagnoseMissingFindings() []Insight {
	var issues []Insight

	// 0. Without data there is no answer, so say that before anything else
	if len(s.input.Undecided) > 0 {
		issues = append(issues, undecidedIssue(s.input.Undecided))
	}

	// 1. Temporal Constraints
	if tsIssue := checkTimeSpan(s.input); tsIssue != nil {
		issues = append(issues, *tsIssue)
	}

	// 2. Predicate Match Coverage
	issues = append(issues, s.diagnoseMatchCoverage()...)

	// 3. Duration/Threshold Analysis
	issues = append(issues, s.diagnoseThresholdGaps()...)

	return issues
}

func undecidedIssue(undecided []UndecidedCheck) Insight {
	first := undecided[0]
	why := first.Reason
	if len(first.MissingFields) > 0 {
		// Without the other assets in the names: --sanitize masks only this one.
		fields := make([]string, len(first.MissingFields))
		for i, f := range first.MissingFields {
			fields[i], _, _ = strings.Cut(f, predicate.OfAsset)
		}
		why = "missing " + strings.Join(slices.Compact(fields), ", ")
	}
	return Insight{
		Case:     ScenarioExpectedNone,
		Signal:   "Some checks are undecided, so safety is not proven",
		Evidence: fmt.Sprintf("%d undecided; the first is control=%s asset=%s: %s", len(undecided), first.ControlID, first.AssetID, why),
		Action:   "Add the missing data to the snapshots; stave apply --indeterminate-only lists every undecided check",
		Command:  "stave apply --indeterminate-only",
		AssetID:  first.AssetID,
	}
}

func (s *session) diagnoseMatchCoverage() []Insight {
	var issues []Insight
	uniqueMatches := s.countUniqueMatches()

	// No control matched any asset despite infrastructure being non-empty.
	if s.hasNoCoverage(uniqueMatches) {
		issues = append(issues, Insight{
			Case:     ScenarioEmptyFindings,
			Signal:   msgNoPredicateMatches,
			Evidence: fmt.Sprintf("0/%d unique resources matched any predicate across %d controls", s.totalAssets, len(s.input.Controls)),
			Action:   "Verify extractor writes expected properties or adjust predicate field paths",
		})
		return issues
	}

	// Individual control matched zero assets — its scope is effectively empty.
	for i := range s.input.Controls {
		ctl := &s.input.Controls[i]
		if s.controlHasNoCoverage(ctl.ID) {
			issues = append(issues, Insight{
				Case:     ScenarioExpectedNone,
				Signal:   fmt.Sprintf("No resources matched predicate for %s", ctl.ID),
				Evidence: fmt.Sprintf("0/%d resources matched: %s", s.totalAssets, extractFieldPath(ctl.UnsafePredicate)),
				Action:   "Verify predicate field path matches resource properties",
			})
		}
	}

	return issues
}

// hasNoCoverage reports whether all controls together matched zero assets
// despite infrastructure being non-empty — a "ghost policy" condition.
func (s *session) hasNoCoverage(uniqueMatches int) bool {
	return uniqueMatches == 0 && s.totalAssets > 0
}

// controlHasNoCoverage reports whether a specific control matched zero assets,
// and could decide that.
func (s *session) controlHasNoCoverage(id kernel.ControlID) bool {
	stat, ok := s.stats[id]
	return ok && len(stat.matchedAssetIDs) == 0 && s.totalAssets > 0 &&
		!slices.ContainsFunc(s.input.Undecided, func(u UndecidedCheck) bool { return u.ControlID == id })
}

func (s *session) diagnoseThresholdGaps() []Insight {
	var issues []Insight
	maxStreak, ctlID := s.globalMaxStreak()

	// Unsafe behavior exists but hasn't matured past the grace period.
	isWithinGracePeriod := maxStreak > 0 && maxStreak <= s.input.MaxUnsafeDuration
	if isWithinGracePeriod {
		issues = append(issues, Insight{
			Case:   ScenarioEmptyFindings,
			Signal: msgMatchesUnderThreshold,
			Evidence: fmt.Sprintf("Max observed streak: %s (control %s); threshold: %s",
				fmtd(maxStreak), ctlID, fmtd(s.input.MaxUnsafeDuration)),
			Action:  fmt.Sprintf("Lower --max-unsafe to below %s to trigger a violation", fmtd(maxStreak)),
			Command: "stave apply --max-unsafe " + fmtd(maxStreak),
		})
	}

	// Case: Logic-reset check
	if detectAnyReset(s.input) {
		issues = append(issues, Insight{
			Case:     ScenarioEmptyFindings,
			Signal:   msgAssetsResetBeforeMax,
			Evidence: "Unsafe streaks were reset when resources became safe",
			Action:   "The unsafe window resets when an asset becomes safe; check if this is expected",
		})
	}

	return issues
}

// diagnoseExistingFindings explains existing findings (e.g., skew, resets).
func (s *session) diagnoseExistingFindings(maxCapturedAt time.Time) []Insight {
	if len(s.input.Snapshots) == 0 {
		return nil
	}

	var issues []Insight

	if skew := buildEvalTimeSkewIssue(s.input.EvalTime, maxCapturedAt); skew != nil {
		issues = append(issues, *skew)
	}

	issues = append(issues, buildTopFindingIssues(s.input.Findings, topFindingLimit)...)
	issues = append(issues, detectStreakResets(s.input)...)

	return issues
}

// computeStats calculates the longest streak and asset match set for every control.
func computeStats(input Input) map[kernel.ControlID]controlStat {
	if len(input.Snapshots) == 0 || len(input.Controls) == 0 {
		return nil
	}

	snaps := sortedSnapshots(input.Snapshots)
	endTime := resolveFinalizationTime(input.EvalTime, snaps[len(snaps)-1].CapturedAt)

	assetHistories := pivotToAssetMajor(snaps)

	// Phase 2: Analyze streaks per control O(Controls * Assets)
	stats := make(map[kernel.ControlID]controlStat, len(input.Controls))
	for i := range input.Controls {
		ctl := &input.Controls[i]
		cs := controlStat{matchedAssetIDs: make(map[asset.ID]struct{})}

		for id, history := range assetHistories {
			streak, matched := analyzeAssetStreak(&assetStreakRequest{
				Points:  history,
				Control: ctl,
				EndTime: endTime,
				Eval:    input.PredicateEval,
			})

			if matched {
				cs.matchedAssetIDs[id] = struct{}{}
			}
			if streak > cs.maxStreak {
				cs.maxStreak = streak
			}
		}
		stats[ctl.ID] = cs
	}

	return stats
}

// Helpers

func pivotToAssetMajor(snaps []asset.Snapshot) map[asset.ID][]observation {
	histories := make(map[asset.ID][]observation)
	for _, snap := range snaps {
		for _, a := range snap.Assets {
			histories[a.ID] = append(histories[a.ID], observation{
				at:         snap.CapturedAt,
				state:      a,
				identities: snap.Identities,
			})
		}
	}
	return histories
}

func (s *session) globalMaxStreak() (time.Duration, string) {
	var best time.Duration
	var bestID string
	for i := range s.input.Controls {
		ctl := &s.input.Controls[i]
		if stat, ok := s.stats[ctl.ID]; ok && stat.maxStreak > best {
			best = stat.maxStreak
			bestID = ctl.ID.String()
		}
	}
	return best, bestID
}

func (s *session) countUniqueMatches() int {
	unique := make(map[asset.ID]struct{})
	for _, stat := range s.stats {
		for id := range stat.matchedAssetIDs {
			unique[id] = struct{}{}
		}
	}
	return len(unique)
}
