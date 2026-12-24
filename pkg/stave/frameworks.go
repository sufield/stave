package stave

import (
	coreevidence "github.com/sufield/stave/internal/core/evidence"
)

// Framework-evidence types: a profile maps a regulatory framework's
// requirements to Stave controls; [EvaluateFrameworks] scores a
// snapshot against profiles. Rendering the result (tables, OSCAL,
// composite reports) is a consumer's job.
// Callers: outside this repository, in stave-grc.
type (
	FrameworkProfile      = coreevidence.FrameworkProfile
	PassThreshold         = coreevidence.PassThreshold
	EvidencePackage       = coreevidence.EvidencePackage
	EvidenceRecord        = coreevidence.EvidenceRecord
	ProfileAssessment     = coreevidence.ProfileAssessment
	RequirementAssessment = coreevidence.RequirementAssessment
	CompositeGapReport    = coreevidence.CompositeGapReport
	SharedGap             = coreevidence.SharedGap
	UniqueGap             = coreevidence.UniqueGap
	GapImpactSummary      = coreevidence.GapImpactSummary
	Citation              = coreevidence.Citation
	ReasoningTrace        = coreevidence.ReasoningTrace
	ObservationProperty   = coreevidence.ObservationProperty
	EvidenceVerdict       = coreevidence.EvidenceVerdict
	RequirementStatus     = coreevidence.RequirementStatus
	ThresholdMode         = coreevidence.ThresholdMode
)

// Evidence verdicts, requirement statuses and pass-threshold modes.
const (
	VerdictPass          = coreevidence.VerdictPass
	VerdictFail          = coreevidence.VerdictFail
	VerdictIncomplete    = coreevidence.VerdictIncomplete
	VerdictNotApplicable = coreevidence.VerdictNotApplicable

	RequirementMet          = coreevidence.RequirementMet
	RequirementNotMet       = coreevidence.RequirementNotMet
	RequirementNotEvaluated = coreevidence.RequirementNotEvaluated
	RequirementIncomplete   = coreevidence.RequirementIncomplete

	ThresholdAll     = coreevidence.ThresholdAll
	ThresholdAny     = coreevidence.ThresholdAny
	ThresholdPercent = coreevidence.ThresholdPercent
)
