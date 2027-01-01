// Package sarif provides SARIF v2.1.0 output for GitHub Code Scanning integration.
//
// TDA in adapters: this writer queries domain predicates
// (Finding.IsChainMember, HasEnrichedContext, ...) to
// decide which SARIF properties to emit. That is acceptable Tell-
// Don't-Ask: the adapter is asking the domain "is this finding in
// state X?" so it can pick a representation. It is NOT acceptable
// for the adapter to reproduce domain logic inline — those checks
// must live on Finding so a single edit on the
// type updates every output adapter at once.
package sarif

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	appcontracts "github.com/sufield/stave/internal/core/contracts"
	policy "github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/internal/core/evaluation"
	"github.com/sufield/stave/internal/core/evaluation/remediation"
	"github.com/sufield/stave/internal/core/findings"
	"github.com/sufield/stave/internal/core/kernel"
)

// Option configures a FindingWriter.
type Option func(*FindingWriter)

// FindingWriter marshals findings as SARIF v2.1.0 JSON.
type FindingWriter struct {
	toolName string
}

var _ appcontracts.FindingMarshaler = (*FindingWriter)(nil)

// NewFindingWriter creates a new SARIF finding marshaler.
func NewFindingWriter(opts ...Option) *FindingWriter {
	w := &FindingWriter{
		toolName: "stave",
	}
	for _, opt := range opts {
		opt(w)
	}
	return w
}

// MarshalFindings transforms enriched findings into SARIF v2.1.0 JSON bytes
// without performing I/O.
//
// Returns an error when enriched is nil rather than panicking on
// the .Findings access — the public marshaller is reachable from
// error paths where the upstream pipeline may legitimately yield
// no result and pass nil through.
func (w *FindingWriter) MarshalFindings(enriched *appcontracts.EnrichedResult) ([]byte, error) {
	if enriched == nil {
		return nil, errors.New("sarif: nil EnrichedResult")
	}
	remFindings := toRemediationFindings(enriched.Findings)
	rules, ruleIndex := buildRules(remFindings)
	results := buildResults(remFindings, ruleIndex)

	if enriched.Result.HasIssues() {
		if err := annotateIssueFingerprints(results, remFindings, enriched.Result.Issues); err != nil {
			return nil, err
		}
	}

	// Append compound chain findings as separate SARIF results.
	// Graph-based chains (from Soufflé) have no constituent individual
	// findings, so without this they are invisible in SARIF output.
	chainResults, chainRules := buildChainResults(enriched.Result.ChainFindings, ruleIndex)
	rules = append(rules, chainRules...)
	results = append(results, chainResults...)

	// Append indeterminate findings as SARIF results with kind: "review".
	// SARIF 2.1.0 §3.27.9: kind "review" means "the result requires
	// human evaluation" — the closest semantic match for indeterminate
	// (data gap prevents automated verdict).
	indetResults, indetRules := buildIndeterminateResults(enriched.IndeterminateFindings, ruleIndex, len(rules))
	rules = append(rules, indetRules...)
	results = append(results, indetResults...)

	report := sarifReport{
		Version: "2.1.0",
		Schema:  "https://docs.oasis-open.org/sarif/sarif/v2.1.0/cos02/schemas/sarif-schema-2.1.0.json",
		Runs: []sarifRun{
			{
				Tool: sarifTool{
					Driver: sarifDriver{
						Name:    w.toolName,
						Version: enriched.Result.Run.StaveVersion,
						Rules:   rules,
					},
				},
				Results:    results,
				Properties: runProperties(&enriched.Result),
			},
		},
	}

	var buf bytes.Buffer
	encoder := json.NewEncoder(&buf)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(report); err != nil {
		return nil, fmt.Errorf("sarif encode: %w", err)
	}
	return buf.Bytes(), nil
}

// runProperties says what the results leave out, with the names of the JSON report.
func runProperties(r *evaluation.ComplianceReport) map[string]any {
	p := map[string]any{}
	for name, n := range map[string]int{
		"violations_omitted":       r.Omitted.Violations,
		"indeterminate_omitted":    r.Omitted.Indeterminate,
		"unchecked_chains_omitted": r.Omitted.UncheckedChains,
	} {
		if n > 0 {
			p[name] = n
		}
	}
	if r.Scope != nil {
		p["scope"] = r.Scope
	}
	return p
}

// verifyPositionalInvariant ensures that the generated SARIF results
// maintain a strict 1-to-1 positional mapping with the source
// findings. The annotate-issue-id loop in MarshalFindings reads
// `results[i]` and `findings[i]` together, so any divergence in
// length means a future change to buildResults (filtering,
// reordering, deduplication) has broken the contract. Failing loud
// at the assertion point names the architectural rule that was
// violated; a silent mismatch would attribute issue-id metadata to
// the wrong SARIF row, sending operators to investigate the wrong
// finding.
func annotateIssueFingerprints(results []sarifResult, findings []remediation.Finding, issues []evaluation.Issue) error {
	if err := verifyPositionalInvariant(results, findings); err != nil {
		return err
	}
	fidToIssue := make(map[string]string, len(findings))
	for _, iss := range issues {
		for _, fid := range iss.MemberFindingIDs {
			fidToIssue[string(fid)] = string(iss.IssueID)
		}
	}
	for i := range results {
		if issueID, ok := fidToIssue[string(findings[i].FindingID)]; ok {
			if results[i].PartialFingerprints == nil {
				results[i].PartialFingerprints = map[string]string{}
			}
			results[i].PartialFingerprints["stave/issue_id"] = issueID
		}
	}
	return nil
}

func verifyPositionalInvariant(results []sarifResult, findings []remediation.Finding) error {
	if len(results) != len(findings) {
		return fmt.Errorf(
			"sarif: positional invariant violated (results: %d, findings: %d); "+
				"buildResults must preserve finding order so issue-id annotations land on the correct row",
			len(results), len(findings),
		)
	}
	return nil
}

// buildRules deduplicates control IDs and builds SARIF rule descriptors.
// Returns the rules slice and a map from control_id to rule index.
func buildRules(findings []remediation.Finding) ([]sarifRule, map[kernel.ControlID]int) {
	ruleIndex := make(map[kernel.ControlID]int, len(findings))
	rules := make([]sarifRule, 0, len(findings))

	for i := range findings {
		f := &findings[i]
		if _, exists := ruleIndex[f.ControlID]; exists {
			continue
		}
		ruleIndex[f.ControlID] = len(rules)
		rule := sarifRule{
			ID:   f.ControlID,
			Name: f.ControlName,
			ShortDescription: sarifMessage{
				Text: f.ControlDescription,
			},
		}
		if f.RemediationSpec.HasAction() {
			rule.Help = &sarifMessage{Text: f.RemediationSpec.Action}
		}
		tags := buildRuleTags(f)
		alts := alternativesAsProperties(f.Alternatives)
		if len(tags) > 0 || len(alts) > 0 {
			rule.Properties = map[string]any{}
			if len(tags) > 0 {
				rule.Properties["tags"] = tags
			}
			if len(alts) > 0 {
				rule.Properties["alternatives"] = alts
			}
		}
		rules = append(rules, rule)
	}

	return rules, ruleIndex
}

// buildResults converts enriched findings to SARIF result objects.
func buildResults(findings []remediation.Finding, ruleIndex map[kernel.ControlID]int) []sarifResult {
	results := make([]sarifResult, 0, len(findings))

	for i := range findings {
		f := &findings[i]
		result := sarifResult{
			RuleID:    f.ControlID,
			RuleIndex: ruleIndex[f.ControlID],
			Level:     f.ControlSeverity.SARIFLevel(),
			Message: sarifMessage{
				Text: buildMessage(f),
			},
			Locations: buildLocations(f),
		}

		// Add the control's static remediation guidance as the fix text.
		fixText := f.RemediationSpec.Action
		if fixText != "" {
			result.Suggestions = []sarifSuggestion{
				{
					Description: sarifMessage{Text: fixText},
					// SARIF 2.1.0 §3.55 requires at least one entry in
					// changes for a valid fix object. Stave does not
					// know a source-file location to patch — findings
					// target cloud resources — so we emit a single
					// placeholder change pointing at the asset URI
					// with the remediation text as insertedContent.
					Changes: []sarifChange{
						{
							ArtifactLocation: sarifArtifactLocation{URI: string(f.AssetID)},
							Replacements: []sarifReplacement{
								{
									DeletedRegion: sarifRegion{
										StartLine:   1,
										StartColumn: 1,
										EndLine:     1,
										EndColumn:   1,
									},
									InsertedContent: sarifMessageString{Text: fixText},
								},
							},
						},
					},
				},
			}
		}

		// Build properties bag with all enrichment context.
		alts := alternativesAsProperties(f.Alternatives)
		props := buildFindingProperties(f, alts)
		if len(props) > 0 {
			result.Properties = props
		}

		results = append(results, result)
	}

	return results
}

func buildLocations(f *remediation.Finding) []sarifLocation {
	if f.HasSource() {
		return []sarifLocation{
			{
				PhysicalLocation: &sarifPhysicalLocation{
					ArtifactLocation: sarifArtifactLocation{
						URI: f.Source.File,
					},
					Region: &sarifRegion{
						StartLine: f.Source.Line,
					},
				},
			},
		}
	}

	// logicalLocation (cloud resource URI) rather than physicalLocation
	// (file:line) — infrastructure findings reference cloud resources, not code.
	return []sarifLocation{
		{
			LogicalLocations: []sarifLogicalLocation{
				{
					Name:               string(f.AssetID),
					FullyQualifiedName: string(f.AssetID),
					Kind:               "resource",
				},
			},
		},
	}
}

// buildMessage creates a human-readable message for a SARIF result.
// Chain-member findings get an [ATTACK PATH] prefix.
func buildMessage(f *remediation.Finding) string {
	var prefix string
	var suffix string
	if f.IsChainMember() {
		prefix = fmt.Sprintf("[ATTACK PATH: %s] ", f.PrimaryChainID())
		suffix = ". This finding is part of a live attack path — chain severity: " + f.PrimaryChainSeverity()
	}
	msg := fmt.Sprintf("%s%s: %s on %s (%s)",
		prefix, f.ControlID, f.ControlName, f.AssetID, f.AssetType)
	if risk := f.TemporalRiskMessage(); risk != "" {
		msg += ". " + risk
	}
	msg += suffix
	return msg
}

// alternativesAsProperties shapes a control's alternative-tool entries
// for the SARIF properties bag. Returns nil when there are no entries
// so callers can branch cleanly on len(alts) > 0.
func alternativesAsProperties(alts []policy.Alternative) []map[string]any {
	if len(alts) == 0 {
		return nil
	}
	out := make([]map[string]any, len(alts))
	for i, a := range alts {
		entry := map[string]any{
			"tool":     a.Tool,
			"check_id": a.CheckID,
			"coverage": string(a.Coverage),
		}
		if a.Note != "" {
			entry["note"] = a.Note
		}
		out[i] = entry
	}
	return out
}

// buildFindingProperties assembles the SARIF properties bag for an
// individual finding, including enrichment fields that were previously
// missing (exploitability, deciding_layer, near_miss_chains, delta,
// exposure_score).
func buildFindingProperties(f *remediation.Finding, alts []map[string]any) map[string]any {
	props := map[string]any{}

	if sev := f.SeverityLabel(); sev != "" {
		props["stave/severity"] = sev
	}
	if !f.AssetLastSeenAt.IsZero() {
		props["stave/asset_last_seen_at"] = f.AssetLastSeenAt.UTC().Format(time.RFC3339)
	}
	if f.HasExploitability() {
		props["stave/exploitability"] = string(f.Exploitability)
	}
	if f.HasDecidingLayer() {
		props["stave/deciding_layer"] = string(f.DecidingLayer)
	}
	if f.HasClassification() {
		props["stave/classification"] = string(f.Classification)
	}
	if f.HasScopeTags() {
		tags := make([]string, len(f.ScopeTags))
		for i, t := range f.ScopeTags {
			tags[i] = string(t)
		}
		props["stave/scope_tags"] = tags
	}
	if f.IsChainMember() {
		props["chain_id"] = f.PrimaryChainID()
		props["chain_severity"] = f.PrimaryChainSeverity()
		props["stage_span"] = f.PrimaryChainStageSpan()
		props["finding_id"] = f.FindingID
	}
	if f.HasNearMissChains() {
		props["stave/near_miss_chains"] = marshalNearMissChains(f.NearMissChains)
	}
	if f.HasReasoningTrace() {
		props["reasoning_trace"] = marshalReasoningTrace(f.ReasoningTrace)
	}
	if len(alts) > 0 {
		props["alternatives"] = alts
	}
	if f.HasDelta() {
		props["stave/delta"] = marshalDelta(f.Delta)
	}

	if len(props) == 0 {
		return nil
	}
	return props
}

func marshalReasoningTrace(trace []evaluation.MatchedClause) []map[string]any {
	out := make([]map[string]any, len(trace))
	for i, mc := range trace {
		out[i] = map[string]any{
			"predicate_expr":  mc.PredicateExpr,
			"observation_key": mc.ObservationKey,
			"operator":        mc.Operator,
			"expected_value":  mc.ExpectedValue,
			"observed_value":  mc.ObservedValue,
		}
	}
	return out
}

func marshalDelta(delta []policy.DeltaPath) []map[string]any {
	out := make([]map[string]any, len(delta))
	for i, d := range delta {
		out[i] = map[string]any{
			"property":      d.PropertyPath,
			"label":         d.PropertyLabel,
			"current_value": d.CurrentValue,
			"fix_action":    d.FixAction,
		}
	}
	return out
}

func marshalNearMissChains(chains []evaluation.NearMissEntry) []map[string]any {
	nm := make([]map[string]any, len(chains))
	for i, n := range chains {
		entry := map[string]any{
			"chain_id":        string(n.ChainID),
			"chain_severity":  n.ChainSeverity.String(),
			"missing_control": string(n.MissingControl),
		}
		if n.MissingControlState != "" {
			entry["missing_control_state"] = string(n.MissingControlState)
		}
		if n.HasControlsFailing() {
			ids := make([]string, len(n.ControlsFailing))
			for j, cid := range n.ControlsFailing {
				ids[j] = string(cid)
			}
			entry["controls_failing"] = ids
		}
		nm[i] = entry
	}
	return nm
}

// buildChainResults converts compound chain findings to SARIF results
// and rules. Returns the results and any new rules (keyed by ChainID)
// that don't already exist in the rule index.
func buildChainResults(chainFindings []findings.CompoundFinding, existingRules map[kernel.ControlID]int) ([]sarifResult, []sarifRule) {
	if len(chainFindings) == 0 {
		return nil, nil
	}

	var results []sarifResult
	var newRules []sarifRule
	chainRuleIndex := make(map[kernel.ChainID]int)

	for i := range chainFindings {
		result, rule := buildOneChainResult(&chainFindings[i], existingRules, chainRuleIndex, len(newRules))
		if rule != nil {
			newRules = append(newRules, *rule)
		}
		results = append(results, result)
	}

	return results, newRules
}

func buildOneChainResult(cf *findings.CompoundFinding, existingRules map[kernel.ControlID]int, chainRuleIndex map[kernel.ChainID]int, newRuleCount int) (sarifResult, *sarifRule) {
	ruleID := kernel.ControlID(cf.ChainID)
	ruleIdx, ruleExists := existingRules[ruleID]
	var newRule *sarifRule
	if !ruleExists {
		if idx, seen := chainRuleIndex[cf.ChainID]; seen {
			ruleIdx = idx
		} else {
			ruleIdx = len(existingRules) + newRuleCount
			chainRuleIndex[cf.ChainID] = ruleIdx
			newRule = &sarifRule{
				ID:   ruleID,
				Name: "Compound Chain: " + string(cf.ChainID),
				ShortDescription: sarifMessage{
					Text: cf.Description,
				},
				Properties: map[string]any{
					"tags": []string{"severity:" + cf.Severity.String(), "compound-chain"},
				},
			}
		}
	}

	props := buildChainProperties(cf)

	return sarifResult{
		RuleID:    ruleID,
		RuleIndex: ruleIdx,
		Level:     cf.Severity.SARIFLevel(),
		Message: sarifMessage{
			Text: cf.Narrative,
		},
		Locations: []sarifLocation{
			{
				LogicalLocations: []sarifLogicalLocation{
					{
						Name:               string(cf.AssetID),
						FullyQualifiedName: string(cf.AssetID),
						Kind:               "resource",
					},
				},
			},
		},
		Properties: props,
	}, newRule
}

func buildChainProperties(cf *findings.CompoundFinding) map[string]any {
	props := map[string]any{
		"stave/severity": cf.Severity.String(),
	}
	if cf.HasControlsFailing() {
		ids := make([]string, len(cf.ControlsFailing))
		for j, cid := range cf.ControlsFailing {
			ids[j] = string(cid)
		}
		props["stave/controls_failing"] = ids
	}
	if len(cf.UnseenAssets) > 0 {
		props["stave/unseen_assets"] = cf.UnseenAssets
	}
	if cf.HasMissingSafeguards() {
		ids := make([]string, len(cf.MissingSafeguards))
		for j, cid := range cf.MissingSafeguards {
			ids[j] = string(cid)
		}
		props["stave/missing_safeguards"] = ids
	}
	if cf.HasAttackStages() {
		stages := make([]string, len(cf.AttackStages))
		for j, s := range cf.AttackStages {
			stages[j] = string(s)
		}
		props["stave/attack_stages"] = stages
	}
	return props
}

// buildIndeterminateResults converts indeterminate findings to SARIF results
// with kind "review" and adds any new rules not already in the index.
// ruleCount is the number of rules before them, chain rules included.
func buildIndeterminateResults(indet []appcontracts.EnrichedFinding, existingRules map[kernel.ControlID]int, ruleCount int) ([]sarifResult, []sarifRule) {
	if len(indet) == 0 {
		return nil, nil
	}

	var results []sarifResult
	var newRules []sarifRule
	localIndex := make(map[kernel.ControlID]int)

	for i := range indet {
		f := &indet[i]
		ruleIdx, exists := existingRules[f.ControlID]
		if !exists {
			if idx, seen := localIndex[f.ControlID]; seen {
				ruleIdx = idx
			} else {
				ruleIdx = ruleCount + len(newRules)
				localIndex[f.ControlID] = ruleIdx
				newRules = append(newRules, sarifRule{
					ID:   f.ControlID,
					Name: f.ControlName,
					ShortDescription: sarifMessage{
						Text: f.ControlDescription,
					},
					Properties: map[string]any{
						"tags": []string{"indeterminate"},
					},
				})
			}
		}

		missing := f.MissingFields()
		msg := fmt.Sprintf("INDETERMINATE: %s on %s (%s) — missing fields: %v",
			f.ControlID, f.AssetID, f.AssetType, missing)

		props := map[string]any{
			"stave/verdict":        "INDETERMINATE",
			"stave/missing_fields": missing,
		}
		if f.InconclusiveReason != "" { // the check ran but could not decide
			msg = fmt.Sprintf("INDETERMINATE: %s on %s (%s) — %s",
				f.ControlID, f.AssetID, f.AssetType, f.InconclusiveReason)
			props["stave/reason"] = f.InconclusiveReason
		}

		result := sarifResult{
			RuleID:    f.ControlID,
			RuleIndex: ruleIdx,
			Kind:      "review",
			Level:     "warning",
			Message:   sarifMessage{Text: msg},
			Locations: []sarifLocation{
				{
					LogicalLocations: []sarifLogicalLocation{
						{
							Name:               string(f.AssetID),
							FullyQualifiedName: string(f.AssetID),
							Kind:               "resource",
						},
					},
				},
			},
			Properties: props,
		}
		results = append(results, result)
	}

	return results, newRules
}

// buildRuleTags creates the tags array for a SARIF rule's properties.
func buildRuleTags(f *remediation.Finding) []string {
	var tags []string
	if f.ControlSeverity.IsSet() {
		tags = append(tags, "severity:"+f.SeverityLabel())
	}
	if f.HasExposure() {
		tags = append(tags, "domain:"+f.ExposureType())
	}
	return tags
}

// toRemediationFindings converts port-boundary enriched findings to
// remediation.Finding for use by core formatting functions.
func toRemediationFindings(fs []appcontracts.EnrichedFinding) []remediation.Finding {
	out := make([]remediation.Finding, len(fs))
	for i := range fs {
		f := &fs[i]
		out[i] = remediation.Finding{
			Finding:         f.Finding,
			RemediationSpec: f.RemediationSpec,
			RemediationPlan: f.RemediationPlan,
		}
	}
	return out
}
