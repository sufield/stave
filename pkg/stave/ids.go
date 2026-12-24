package stave

import (
	"github.com/sufield/stave/internal/core/asset"
	policy "github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/internal/core/kernel"
)

// ControlID identifies a control definition. Aliased from the
// internal kernel package — library consumers get the same type the
// evaluation engine uses, with zero conversion cost.
// Callers: outside this repository, in stave-author, compliance-diff, genassetschemas, remediation, semantic-diff, souffle, validate-universals.
type ControlID = kernel.ControlID

// AssetID identifies an asset (e.g. an S3 bucket, an IAM policy).
// Aliased from the internal asset package.
// Callers: outside this repository, in bucket-intent, stave-hackerone-tests.
type AssetID = asset.ID

// AssetType categorizes an asset (e.g. "storage_bucket",
// "iam_policy"). Aliased from the internal kernel package.
// Callers: outside this repository, in stave-author, genassetschemas, remediation, semantic-diff, souffle.
type AssetType = kernel.AssetType

// Vendor identifies the provider of an asset (e.g. "aws", "gcp").
// Aliased from the internal kernel package.
type Vendor = kernel.Vendor

// ScopeTag labels a control or finding with domain scope (e.g.
// "aws", "s3"). Aliased from the internal kernel package.
// Callers: outside this repository, in compliance-diff, triage.
type ScopeTag = kernel.ScopeTag

// FindingID is the stable per-(control, asset) fingerprint the
// evaluation engine emits. See [evaluation.StableFindingID] for the
// derivation. Aliased from the internal kernel package so consumers
// can compare values from Finding.FindingID with elements of
// Issue.MemberFindingIDs (e.g. via [slices.Contains]) without
// string casts.
type FindingID = kernel.FindingID

// ChainID identifies a compound-risk chain definition (e.g.
// "privilege_escalation_path"). Aliased from the internal kernel
// package so consumers can compare values from ChainFinding.ChainID
// with elements of Finding.ChainMembership[i].ChainID without string
// casts.
type ChainID = kernel.ChainID

// Classification marks a control's semantic evaluation role.
// Aliased from the internal controldef package.
type Classification = policy.Classification

// Classification constants. These mirror the internal values —
// consumers can compare library findings against these names
// without importing internal packages.
const (
	StateAssertion     Classification = policy.ClassificationStateAssertion // Callers: outside this repository, in bucket-intent.
	ParameterizedCheck Classification = policy.ClassificationParameterizedCheck
	AbsenceCheck       Classification = policy.ClassificationAbsenceCheck
	AggregateCheck     Classification = policy.ClassificationAggregateCheck
)

// Severity is the human-readable severity level of a control or
// finding. The internal engine uses an ordered int type; at the
// library boundary the string form is easier to consume.
type Severity string

// Severity constants in order from lowest to highest.
const (
	SeverityInfo     Severity = "info"
	SeverityLow      Severity = "low"
	SeverityMedium   Severity = "medium"
	SeverityHigh     Severity = "high"
	SeverityCritical Severity = "critical"
)

// Status is the high-level security posture after evaluation.
type Status string

// Status constants matching the engine's SecurityState values.
const (
	StatusCompliant    Status = "COMPLIANT"
	StatusAtRisk       Status = "AT_RISK"
	StatusNonCompliant Status = "NON_COMPLIANT"
	// StatusInconclusive: no violation, but some checks are indeterminate
	// or some assets were not evaluated, so safety is not proven.
	StatusInconclusive Status = "INCONCLUSIVE"
)

// ExemptionConfig holds asset-level exemption rules. Aliased from the
// internal controldef package because the type carries internal
// indexing state (sync.Once-guarded lookup maps); mirroring would
// duplicate the indexing logic.
type ExemptionConfig = policy.ExemptionConfig

// ExemptionRule is a single exemption pattern. Aliased so
// callers can build ExemptionConfig values directly.
type ExemptionRule = policy.ExemptionRule

// AcknowledgmentConfig holds accepted-risk acknowledgments.
// Aliased from controldef for the same reason as ExemptionConfig.
type AcknowledgmentConfig = policy.AcknowledgmentConfig

// ExceptionConfig holds time-boxed control/asset exceptions.
type ExceptionConfig = policy.ExceptionConfig

// AcknowledgmentRule is a single accepted-risk record.
type AcknowledgmentRule = policy.AcknowledgmentRule
