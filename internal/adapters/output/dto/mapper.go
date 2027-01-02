package dto

import (
	"errors"
	"strings"

	"github.com/sufield/stave/internal/core/evaluation"
	"github.com/sufield/stave/internal/core/evaluation/remediation"
	"github.com/sufield/stave/internal/core/report"
)

// FromEvaluation projects a report.Assessment into a ResultDTO.
// Returns an error when e is nil so callers surface the upstream
// pipeline failure instead of producing empty-but-valid JSON.
func FromEvaluation(e *report.Assessment) (ResultDTO, error) {
	if e == nil {
		return ResultDTO{}, errors.New("dto: nil assessment")
	}
	return ResultDTO{
		SchemaVersion:          e.SchemaVersion,
		Kind:                   string(e.Kind),
		Run:                    NewRunInfoDTO(e.Run),
		SecurityState:          e.Status,
		AtomicFindingsOmitted:  e.AtomicFindingsOmitted,
		ViolationsOmitted:      e.ViolationsOmitted,
		IndeterminateOmitted:   e.IndeterminateOmitted,
		UncheckedChainsOmitted: e.UncheckedChainsOmitted,
		Scope:                  e.Scope,
		RiskSignals:            listOf(fromAtRiskItems(e.RiskSignals), e.EmptyLists),
		Findings:               fromFindings(e.Findings),
		Indeterminate:          listOf(fromIndeterminateFindings(e.IndeterminateFindings), e.EmptyLists),
		UnevaluatedAssets:      listOf(fromUnevaluatedAssets(e.UnevaluatedAssets), e.EmptyLists),
		UnlistedKinds:          listOf(e.UnlistedKinds, e.EmptyLists),
		UnreadPolicies:         listOf(e.UnreadPolicies, e.EmptyLists),
		Assets:                 e.Assets,
		MarkerFindings:         listOf(fromFindings(e.MarkerFindings), e.EmptyLists),
		ChainFindings:          listOf(fromCompoundFindings(e.ChainFindings, e.Findings), e.EmptyLists),
		NearMissChains:         fromNearMissChains(e.NearMissChains),
		UncheckedChains:        listOf(mapSlice(e.UncheckedChains, fromUncheckedChain), e.EmptyLists),
		ChainRules:             e.ChainRules,
		Issues:                 listOf(fromIssues(e.Issues), e.EmptyLists),
		RemediationGroups:      fromRemediationGroups(e.RemediationGroups),
		SkippedControls:        fromSkippedControls(e.SkippedControls),
		ExemptedAssets:         listOf(fromExemptedAssets(e.ExemptedAssets), e.EmptyLists),
		CoveragePosture:        FromCoverageIndex(e.CoveragePosture),
		Extensions:             NewExtensionsDTO(e.Extensions),
	}, nil
}

// fromIndeterminateFindings converts remediation.Finding values whose
// misconfigurations are all field-absent into IndeterminateDTO.
func fromIndeterminateFindings(fs []remediation.Finding) []IndeterminateDTO {
	if len(fs) == 0 {
		return nil
	}
	out := make([]IndeterminateDTO, len(fs))
	for i := range fs {
		f := &fs[i]
		out[i] = IndeterminateDTO{
			ControlID:     string(f.ControlID),
			ControlName:   f.ControlName,
			Severity:      f.ControlSeverity.String(),
			AssetID:       string(f.AssetID),
			AssetType:     string(f.AssetType),
			Verdict:       "INDETERMINATE",
			MissingFields: f.MissingFields(),
			GapCause:      classifyGapCause(f.MissingFields()),
		}
		if f.InconclusiveReason != "" {
			out[i].GapCause, out[i].Reason = "inconclusive", f.InconclusiveReason
			out[i].PassesNow = f.PassesNow
		}
	}
	return out
}

// classifyGapCause infers the gap cause from the missing field paths.
// Four categories, aligned with gaps/remediation.go:
//   - tag_gap: tag or intent fields
//   - api_gap: secondary API calls (access_advisor, permission_drift)
//   - collector_gap: cross-inventory analysis (has_ghost_, delegation)
//   - derived_gap: everything else (agent-fixable mapping additions)
func classifyGapCause(fields []string) string {
	for _, f := range fields {
		if strings.Contains(f, "tag") || strings.Contains(f, "stave:") || strings.Contains(f, "intent") {
			return "tag_gap"
		}
		if strings.Contains(f, "permission_drift") || strings.Contains(f, "access_advisor") ||
			strings.Contains(f, "unused_service") {
			return "api_gap"
		}
		if strings.Contains(f, "has_ghost_") || strings.Contains(f, "intent_match") ||
			strings.Contains(f, "delegation") {
			return "collector_gap"
		}
	}
	return "derived_gap"
}

// fromIssues converts evaluation.Issue values into the DTO shape.
func fromIssues(is []evaluation.Issue) []IssueDTO {
	if len(is) == 0 {
		return nil
	}
	out := make([]IssueDTO, len(is))
	for i, iss := range is {
		out[i] = IssueDTO{
			IssueID:           string(iss.IssueID),
			AssetID:           string(iss.AssetID),
			SharedKeys:        iss.SharedKeyStrings(),
			HeadlineFindingID: string(iss.HeadlineFindingID),
			MemberFindingIDs:  iss.MemberFindingIDStrings(),
		}
	}
	return out
}

// listOf gives an empty list when empty is set, and otherwise nil, which the JSON
// leaves out.
func listOf[T any](s []T, empty bool) []T {
	switch {
	case len(s) > 0:
		return s
	case empty:
		return []T{}
	}
	return nil
}

func mapSlice[T, U any](s []T, f func(T) U) []U {
	if s == nil {
		return nil
	}
	out := make([]U, len(s))
	for i, v := range s {
		out[i] = f(v)
	}
	return out
}

func fromUnevaluatedAssets(in []evaluation.UnevaluatedAsset) []UnevaluatedAssetDTO {
	if len(in) == 0 {
		return nil
	}
	out := make([]UnevaluatedAssetDTO, len(in))
	for i, u := range in {
		out[i] = UnevaluatedAssetDTO{AssetID: string(u.AssetID), AssetType: string(u.AssetType)}
	}
	return out
}
