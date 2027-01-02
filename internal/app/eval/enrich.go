package eval

import (
	"cmp"
	"errors"
	"slices"
	"strings"

	"github.com/sufield/stave/internal/core/asset"
	appcontracts "github.com/sufield/stave/internal/core/contracts"
	policy "github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/internal/core/evaluation"
	"github.com/sufield/stave/internal/core/evaluation/remediation"
	"github.com/sufield/stave/internal/core/findings"
	"github.com/sufield/stave/internal/core/kernel"
	"github.com/sufield/stave/internal/core/predicate"
)

// Enrich enriches findings from the result and returns a fully-sanitized
// EnrichedResult suitable for passing to a FindingMarshaler. All
// metadata that needs sanitization — findings, exempted assets, input
// hashes, sidecar finding collections, metadata paths — is handled
// here so marshalers receive clean data.
func Enrich(enricher remediation.FindingEnricher, sanitizer kernel.Sanitizer, result *evaluation.ComplianceReport) (appcontracts.EnrichedResult, error) {
	findings, err := PrepareFindings(enricher, sanitizer, result)
	if err != nil {
		return appcontracts.EnrichedResult{}, err
	}
	indeterminate := PrepareIndeterminateFindings(enricher, sanitizer, result)
	markers := PrepareMarkerFindings(enricher, sanitizer, result)
	skippedAssets := result.ExemptedAssets
	run := result.Run
	resultCopy := *result
	if sanitizer != nil {
		skippedAssets = SanitizeExemptedAssets(sanitizer, skippedAssets)
		run.InputHashes = SanitizeInputHashKeys(sanitizer, run.InputHashes)
		sanitizeResultSidecars(sanitizer, &resultCopy)
	}
	return appcontracts.EnrichedResult{
		Result:                resultCopy,
		Findings:              findings,
		IndeterminateFindings: indeterminate,
		MarkerFindings:        markers,
		ExemptedAssets:        skippedAssets,
		Run:                   run,
	}, nil
}

// PrepareIndeterminateFindings enriches indeterminate findings the same way
// as regular findings. Returns nil when the report has no indeterminate findings.
func PrepareIndeterminateFindings(enricher remediation.FindingEnricher, sanitizer kernel.Sanitizer, result *evaluation.ComplianceReport) []appcontracts.EnrichedFinding {
	if enricher == nil || result == nil || len(result.IndeterminateFindings) == 0 {
		return nil
	}
	findings := enricher.EnrichIndeterminateFindings(result)
	if sanitizer != nil {
		findings = SanitizeFindings(sanitizer, findings)
	}
	return toEnrichedFindings(findings)
}

// PrepareMarkerFindings is the marker counterpart to PrepareFindings.
// Routes report.MarkerFindings through the enricher and (optionally)
// the sanitizer so renderers reuse the violation field semantics for
// asset-id masking, etc. Returns nil when the report has no marker
// findings (the common path in catalogs without marker controls).
func PrepareMarkerFindings(enricher remediation.FindingEnricher, sanitizer kernel.Sanitizer, result *evaluation.ComplianceReport) []appcontracts.EnrichedFinding {
	if enricher == nil || result == nil || len(result.MarkerFindings) == 0 {
		return nil
	}
	findings := enricher.EnrichMarkerFindings(result)
	if sanitizer != nil {
		findings = SanitizeFindings(sanitizer, findings)
	}
	return toEnrichedFindings(findings)
}

// sanitizeResultSidecars masks asset identifiers across report sidecars
// (RiskSignals, WithinLimit, ChainFindings, NearMissChains, UncheckedChains, Metadata.ResolvedPaths).
// Findings (including suppressed) are sanitized by the main loop.
func sanitizeResultSidecars(s kernel.Sanitizer, r *evaluation.ComplianceReport) {
	for _, list := range []*findings.ThresholdItems{&r.RiskSignals, &r.WithinLimit} {
		*list = slices.Clone(*list)
		for i := range *list {
			(*list)[i].AssetID = asset.ID(s.ID(string((*list)[i].AssetID)))
		}
	}
	if r.HasChainFindings() {
		r.ChainFindings = sanitizeChainFindings(s, r.ChainFindings)
	}
	if len(r.NearMissChains) > 0 {
		nearMisses := slices.Clone(r.NearMissChains)
		for i := range nearMisses {
			nearMisses[i].ScopeID = sanitizeOptionalID(s, nearMisses[i].ScopeID) // often a raw asset ID
		}
		r.NearMissChains = nearMisses
	}
	if len(r.UncheckedChains) > 0 {
		unchecked := slices.Clone(r.UncheckedChains)
		for i := range unchecked {
			unchecked[i].ScopeID = sanitizeOptionalID(s, unchecked[i].ScopeID) // often a raw asset ID
			unchecked[i].MissingFields = predicate.MaskAssets(unchecked[i].MissingFields, s.ID)
		}
		r.UncheckedChains = unchecked
	}
	if r.HasIssues() {
		issues := make([]evaluation.Issue, len(r.Issues))
		for i := range r.Issues {
			issue := r.Issues[i]
			issue.AssetID = asset.ID(s.ID(string(issue.AssetID)))
			issue.IssueID = kernel.IssueID(sanitizeOptionalID(s, string(issue.IssueID)))
			issue.HeadlineFindingID = sanitizeFindingID(s, issue.HeadlineFindingID)
			if len(issue.MemberFindingIDs) > 0 {
				members := make([]kernel.FindingID, len(issue.MemberFindingIDs))
				for j, id := range issue.MemberFindingIDs {
					members[j] = sanitizeFindingID(s, id)
				}
				issue.MemberFindingIDs = members
			}
			issues[i] = issue
		}
		r.Issues = issues
	}
	if len(r.UnevaluatedAssets) > 0 {
		unevaluated := make([]evaluation.UnevaluatedAsset, len(r.UnevaluatedAssets))
		for i, u := range r.UnevaluatedAssets {
			u.AssetID = asset.ID(s.ID(string(u.AssetID)))
			unevaluated[i] = u
		}
		r.UnevaluatedAssets = unevaluated
	}
	if len(r.UnlistedKinds) > 0 {
		r.UnlistedKinds = slices.Clone(r.UnlistedKinds)
		for i := range r.UnlistedKinds {
			r.UnlistedKinds[i].AssetID = asset.ID(s.ID(string(r.UnlistedKinds[i].AssetID)))
		}
		// The order must not hint at the names.
		slices.SortStableFunc(r.UnlistedKinds, func(a, b evaluation.UnlistedKind) int { return cmp.Compare(a.AssetID, b.AssetID) })
	}
	if len(r.UnreadPolicies) > 0 {
		r.UnreadPolicies = slices.Clone(r.UnreadPolicies)
		for i := range r.UnreadPolicies {
			r.UnreadPolicies[i].AssetID = asset.ID(s.ID(string(r.UnreadPolicies[i].AssetID)))
		}
		slices.SortStableFunc(r.UnreadPolicies, func(a, b evaluation.UnreadPolicy) int { return cmp.Compare(a.AssetID, b.AssetID) })
	}
	if len(r.Assets) > 0 {
		r.Assets = slices.Clone(r.Assets)
		for i := range r.Assets {
			r.Assets[i].AssetID = asset.ID(s.ID(string(r.Assets[i].AssetID)))
		}
		// The order must not hint at the names.
		slices.SortFunc(r.Assets, func(a, b evaluation.SeenAsset) int { return cmp.Compare(a.AssetID, b.AssetID) })
	}
	if r.Metadata.ResolvedPaths.Controls != "" {
		r.Metadata.ResolvedPaths.Controls = s.Path(r.Metadata.ResolvedPaths.Controls)
	}
	if r.Metadata.ResolvedPaths.Observations != "" {
		r.Metadata.ResolvedPaths.Observations = s.Path(r.Metadata.ResolvedPaths.Observations)
	}
}

func sanitizeChainFindings(s kernel.Sanitizer, in []findings.CompoundFinding) []findings.CompoundFinding {
	out := make([]findings.CompoundFinding, len(in))
	for i := range in {
		cf := in[i]
		cf.AssetID = asset.ID(s.ID(string(cf.AssetID)))
		cf.FindingID = sanitizeFindingID(s, cf.FindingID)
		cf.ScopeID = sanitizeOptionalID(s, cf.ScopeID)
		if cf.HasContributingAssets() {
			contrib := make([]asset.ID, len(cf.ContributingAssets))
			for j, a := range cf.ContributingAssets {
				contrib[j] = asset.ID(s.ID(string(a)))
			}
			cf.ContributingAssets = contrib
		}
		cf.UnseenAssets = slices.Clone(cf.UnseenAssets)
		for j := range cf.UnseenAssets {
			cf.UnseenAssets[j].AssetID = asset.ID(s.ID(string(cf.UnseenAssets[j].AssetID)))
		}
		out[i] = cf
	}
	return out
}

// Finding, issue and chain IDs are unkeyed hashes of the raw asset ID,
// so a sanitized report that kept them would let a reader confirm a
// guessed asset name offline. Masking them with the same keyed
// sanitizer keeps cross-references (issue -> member findings) intact.
func sanitizeFindingID(s kernel.Sanitizer, id kernel.FindingID) kernel.FindingID {
	return kernel.FindingID(sanitizeOptionalID(s, string(id)))
}

func sanitizeOptionalID(s kernel.Sanitizer, id string) string {
	if id == "" {
		return ""
	}
	return s.ID(id)
}

// PrepareFindings enriches findings from the result and optionally sanitizes them.
// If sanitizer is nil, sanitization is skipped.
// Returns an error if enricher is nil.
func PrepareFindings(enricher remediation.FindingEnricher, sanitizer kernel.Sanitizer, result *evaluation.ComplianceReport) ([]appcontracts.EnrichedFinding, error) {
	if enricher == nil {
		return nil, errors.New("enricher must not be nil")
	}
	findings := enricher.EnrichFindings(result)
	if sanitizer != nil {
		findings = SanitizeFindings(sanitizer, findings)
	}
	return toEnrichedFindings(findings), nil
}

// SanitizeFindings returns sanitized copies of a slice of findings
// with infrastructure identifiers masked by deterministic tokens.
func SanitizeFindings(s kernel.Sanitizer, findings []remediation.Finding) []remediation.Finding {
	out := make([]remediation.Finding, len(findings))
	for i := range findings {
		f := &findings[i]
		out[i] = sanitizeFinding(f, s)
	}
	return out
}

func sanitizeFinding(f *remediation.Finding, s kernel.Sanitizer) remediation.Finding {
	out := *f
	out.AssetID = asset.ID(s.ID(string(f.AssetID)))
	out.FindingID = sanitizeFindingID(s, f.FindingID)

	if f.HasSource() {
		src := *f.Source
		src.File = s.Path(src.File)
		out.Source = &src
	}

	out.Evidence = SanitizeEvidence(s, f.Evidence)
	out.ContributingFactIDs = kernel.SanitizeStrings(f.ContributingFactIDs, s) // hashes of the asset ID
	if f.Suppression != nil {
		// Free text: a person may have named the asset or account in it.
		sup := *f.Suppression
		sup.Reason = s.Value(sup.Reason)
		sup.Rationale = s.Value(sup.Rationale)
		out.Suppression = &sup
	}

	out.ReasoningTrace = sanitizeTrace(f.ReasoningTrace, s)
	out.Delta = sanitizeDelta(f.Delta, s)

	if f.RemediationPlan != nil {
		plan := *f.RemediationPlan
		plan.Target.AssetID = asset.ID(s.ID(string(plan.Target.AssetID)))
		out.RemediationPlan = &plan
	}

	return out
}

// SanitizeEvidence returns a copy of e with observed values masked.
func SanitizeEvidence(s kernel.Sanitizer, e evaluation.Evidence) evaluation.Evidence {
	if len(e.Misconfigurations) > 0 {
		masked := make([]policy.Misconfiguration, len(e.Misconfigurations))
		for i, m := range e.Misconfigurations {
			m.ActualValue = kernel.SanitizeValue(m.ActualValue, s)
			m.Property = predicate.NewFieldPath(predicate.MaskAssets([]string{m.Property.String()}, s.ID)[0])
			masked[i] = m
		}
		e.Misconfigurations = masked
	}
	if e.SourceEvidence != nil {
		se := *e.SourceEvidence
		se.IdentityStatements = kernel.SanitizeStrings(se.IdentityStatements, s)
		se.ResourceGrantees = kernel.SanitizeStrings(se.ResourceGrantees, s)
		e.SourceEvidence = &se
	}
	return e
}

func sanitizeTrace(trace []evaluation.MatchedClause, s kernel.Sanitizer) []evaluation.MatchedClause {
	if len(trace) == 0 {
		return nil
	}
	out := make([]evaluation.MatchedClause, len(trace))
	for i, mc := range trace {
		mc.ObservedValue = kernel.SanitizeValue(mc.ObservedValue, s)
		out[i] = mc
	}
	return out
}

func sanitizeDelta(delta []policy.DeltaPath, s kernel.Sanitizer) []policy.DeltaPath {
	if len(delta) == 0 {
		return nil
	}
	out := make([]policy.DeltaPath, len(delta))
	for i, d := range delta {
		masked := s.Value(d.CurrentValue)
		// The fix text quotes the value: "change from current value (X)".
		d.FixAction = strings.ReplaceAll(d.FixAction, "("+d.CurrentValue+")", "("+masked+")")
		d.CurrentValue = masked
		out[i] = d
	}
	return out
}

// toEnrichedFindings converts remediation findings to the port-boundary type.
// The two struct types have identical underlying layouts, so this is a
// field-level copy with no semantic transformation.
func toEnrichedFindings(fs []remediation.Finding) []appcontracts.EnrichedFinding {
	out := make([]appcontracts.EnrichedFinding, len(fs))
	for i := range fs {
		f := &fs[i]
		out[i] = appcontracts.EnrichedFinding{
			Finding:         f.Finding,
			RemediationSpec: f.RemediationSpec,
			RemediationPlan: f.RemediationPlan,
		}
	}
	return out
}

// SanitizeExemptedAssets returns sanitized copies of exempted assets.
func SanitizeExemptedAssets(s kernel.Sanitizer, assets []asset.ExemptedAsset) []asset.ExemptedAsset {
	out := make([]asset.ExemptedAsset, len(assets))
	for i, a := range assets {
		a.ID = asset.ID(s.ID(string(a.ID)))
		a.Pattern = s.Value(a.Pattern) // often the asset ID itself
		a.Reason = s.Value(a.Reason)   // free text, like Suppression.Reason
		out[i] = a
	}
	return out
}

// SanitizeInputHashKeys returns a copy with file keys sanitized to basenames.
func SanitizeInputHashKeys(s kernel.Sanitizer, h *evaluation.InputHashes) *evaluation.InputHashes {
	if h == nil {
		return nil
	}
	sanitizedFiles := make(map[evaluation.FilePath]kernel.Digest, len(h.Files))
	for path, digest := range h.Files {
		sanitizedFiles[evaluation.FilePath(s.Path(string(path)))] = digest
	}
	return &evaluation.InputHashes{
		Files:   sanitizedFiles,
		Overall: h.Overall,
	}
}
