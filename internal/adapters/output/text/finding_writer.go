// Package text provides text-based output functionality for evaluation results.
// It handles formatting and writing of findings as human-readable text.
//
// TDA in adapters: this writer queries domain predicates
// (HasAlternatives, TemporalRiskMessage, PrimaryChain*, IsOverdue,
// ...) to decide which sections to render and what phrasing to use.
// That is acceptable Tell-Don't-Ask: the renderer asks the domain
// "is X true?" and picks a representation. It is NOT acceptable for
// the renderer to reproduce domain logic inline (e.g. composing a
// chain narrative from raw chain membership fields, or deciding SLA
// breach from raw deadline math) — those decisions belong on
// Finding so a single edit updates every output adapter at once.
package text

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	schemas "github.com/sufield/stave/internal/contracts/schema"
	"github.com/sufield/stave/internal/core/asset"
	appcontracts "github.com/sufield/stave/internal/core/contracts"
	policy "github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/internal/core/evaluation"
	"github.com/sufield/stave/internal/core/evaluation/remediation"
	"github.com/sufield/stave/internal/core/findings"
	"github.com/sufield/stave/internal/core/kernel"
	"github.com/sufield/stave/internal/env"
	"github.com/sufield/stave/internal/platform/crypto"
)

// FindingWriter marshals findings as human-readable text.
type FindingWriter struct {
	Verbose              bool
	ShowAllIndeterminate bool
	// Controls are the controls of the run. They tell an asset type that no
	// control applies to from one whose controls read none of its fields.
	Controls []policy.ControlDefinition
	// Snapshots hold the kinds of the assets, for the hint on an asset type
	// that no control applies to.
	Snapshots []asset.Snapshot
}

var _ appcontracts.FindingMarshaler = (*FindingWriter)(nil)

// MarshalFindings transforms enriched findings into human-readable text bytes
// without performing I/O.
//
// Returns an error when enriched is nil rather than panicking on
// the .Result access. Mirrors the same nil-guard added to the SARIF
// and JSON marshallers.
func (w *FindingWriter) MarshalFindings(enriched *appcontracts.EnrichedResult) ([]byte, error) {
	if enriched == nil {
		return nil, errors.New("text: nil EnrichedResult")
	}
	if w.Verbose {
		return w.marshalVerbose(enriched)
	}
	return w.marshalConcise(enriched)
}

func (w *FindingWriter) marshalVerbose(enriched *appcontracts.EnrichedResult) ([]byte, error) {
	var buf bytes.Buffer
	d := &drawer{w: &buf}
	result := enriched.Result

	w.writeHeader(d, &result)
	if !result.HasFindings() && !result.HasChainFindings() { // markers alone can complete a chain
		w.writeNoViolationsSummary(d, len(result.WithinLimit))
		w.writeWithinLimit(d, result.WithinLimit)
		w.writeIndeterminate(d, enriched)
		w.writeUnevaluated(d, result.UnevaluatedAssets)
		w.writeUnlistedKinds(d, result.UnlistedKinds)
		w.writeUnreadPolicies(d, result.UnreadPolicies)
		writeUncheckedChains(d, result.UncheckedChains)
		if d.err != nil {
			return nil, d.err
		}
		return buf.Bytes(), nil
	}

	remFindings := toRemediationFindings(enriched.Findings)
	w.writeIssues(d, &result)
	w.writeViolationsFromEnriched(d, &result, remFindings)
	w.writeChainFindings(d, &result)
	writeUncheckedChains(d, result.UncheckedChains)
	w.writeAttackStageSummary(d, &result)
	w.writeRemediationGroups(d, remFindings)
	w.writeWithinLimit(d, result.WithinLimit)
	w.writeIndeterminate(d, enriched)
	w.writeUnevaluated(d, result.UnevaluatedAssets)
	w.writeUnlistedKinds(d, result.UnlistedKinds)
	w.writeUnreadPolicies(d, result.UnreadPolicies)
	w.writeSkippedControls(d, &result)
	writeExemptedAssets(d, enriched)

	if d.err != nil {
		return nil, d.err
	}
	return buf.Bytes(), nil
}

func (w *FindingWriter) marshalConcise(enriched *appcontracts.EnrichedResult) ([]byte, error) {
	var buf bytes.Buffer
	d := &drawer{w: &buf}
	result := enriched.Result

	w.writeHeader(d, &result)
	if !result.HasFindings() && !result.HasChainFindings() { // markers alone can complete a chain
		w.writeNoViolationsSummary(d, len(result.WithinLimit))
		w.writeWithinLimit(d, result.WithinLimit)
		w.writeIndeterminate(d, enriched)
		w.writeUnevaluated(d, result.UnevaluatedAssets)
		w.writeUnlistedKinds(d, result.UnlistedKinds)
		w.writeUnreadPolicies(d, result.UnreadPolicies)
		writeUncheckedChains(d, result.UncheckedChains)
		if d.err != nil {
			return nil, d.err
		}
		return buf.Bytes(), nil
	}

	w.writeConciseTable(d, enriched)
	w.writeWithinLimit(d, result.WithinLimit)
	w.writeIndeterminate(d, enriched)
	w.writeUnevaluated(d, result.UnevaluatedAssets)
	w.writeUnlistedKinds(d, result.UnlistedKinds)
	w.writeUnreadPolicies(d, result.UnreadPolicies)

	if result.HasChainFindings() {
		d.f("\nCompound Chains: %d\n", len(result.ChainFindings))
		for i := range result.ChainFindings {
			d.f("  [%s] %s\n", result.ChainFindings[i].Severity, result.ChainFindings[i].ChainID)
			writeUnseenAssets(d, "    ", result.ChainFindings[i].UnseenAssets)
		}
	}
	writeConciseNearMiss(d, &result)
	writeUncheckedChains(d, result.UncheckedChains)

	if !env.Demo.IsTrue() {
		d.f("\nRun with --verbose for full evidence, reasoning, and remediation.\n")
	}

	if d.err != nil {
		return nil, d.err
	}
	return buf.Bytes(), nil
}

// writeConciseNearMiss shows only the highest-severity near-miss chain
// in concise output, plus a pointer to the full list in JSON output.
func writeConciseNearMiss(d *drawer, result *evaluation.ComplianceReport) {
	nm := result.TopNearMissChain()
	if nm == nil {
		return
	}
	total := len(result.NearMissChains)
	d.f("\nNear-Miss Chains: %d\n", total)
	state := ""
	switch nm.MissingControlState {
	case findings.MissingControlUndecided:
		state = " (undecided: data is missing)"
	case findings.MissingControlWithinLimit:
		state = " (within its time limit: already unsafe)"
	case findings.MissingControlNotEvaluated:
		state = " (not evaluated)"
	}
	d.f("  [%s] %s — missing: %s%s\n", nm.Severity, nm.ChainID, nm.MissingControl, state)
	if total > 1 {
		d.f("  ... and %d more. To list all near-miss chains, re-run with:\n", total-1)
		d.f("    stave apply <same flags> --format json | jq '.near_miss_chains'\n")
	}
}

// writeUncheckedChains shows the most severe chain that data gaps kept from
// being decided, and how to list the rest.
func writeUncheckedChains(d *drawer, chains []findings.UncheckedChain) {
	if len(chains) == 0 {
		return
	}
	top := &chains[0]
	for i := range chains {
		if chains[i].Severity.Compare(top.Severity) > 0 {
			top = &chains[i]
		}
	}
	d.f("\nChains not fully checked: %d (data is missing, so they may be complete)\n", len(chains))
	d.f("  [%s] %s\n", top.Severity, top.ChainID)
	if len(top.ControlsUndecided) > 0 {
		d.f("    Undecided: %s\n", strings.Join(controlIDStrings(top.ControlsUndecided), ", "))
	}
	if top.ScopeID == "" { // nothing above names the field that links the assets
		d.f("    Missing: %s\n", strings.Join(top.MissingFields, ", "))
	}
	if len(chains) > 1 {
		d.f("  ... and %d more. To list them all, re-run with:\n", len(chains)-1)
		d.f("    stave apply <same flags> --format json | jq '.unchecked_chains'\n")
	}
}

func (w *FindingWriter) writeConciseTable(d *drawer, enriched *appcontracts.EnrichedResult) {
	hasMITRE := false
	for i := range enriched.Findings {
		if extractMITRE(enriched.Findings[i].CorpusReference) != "" {
			hasMITRE = true
			break
		}
	}

	d.ln("Findings")
	d.ln("--------")
	if hasMITRE {
		d.f("  %-4s %-10s %-12s %-44s %s\n", "#", "Severity", "MITRE", "Control", "Asset")
	} else {
		d.f("  %-4s %-10s %-44s %s\n", "#", "Severity", "Control", "Asset")
	}
	for i := range enriched.Findings {
		writeConciseRow(d, i+1, &enriched.Findings[i], hasMITRE)
	}
}

func writeConciseRow(d *drawer, num int, f *appcontracts.EnrichedFinding, hasMITRE bool) {
	mitre := extractMITRE(f.CorpusReference)
	control := string(f.ControlID)
	assetName := shortAssetID(string(f.AssetID))
	if hasMITRE {
		d.f("  %-4d %-10s %-12s %-44s %s\n",
			num, f.ControlSeverity, mitre, control, assetName)
	} else {
		d.f("  %-4d %-10s %-44s %s\n",
			num, f.ControlSeverity, control, assetName)
	}
	writeAccepted(d, "       ", &f.Finding)
	writeLastSeen(d, "       ", "", f.AssetLastSeenAt)
	if f.ControlName != "" {
		d.f("  %4s %s\n", "", f.ControlName)
	}
	if f.Defect != "" {
		d.f("  %4s Trigger: %s\n", "", f.Defect)
	}
}

// writeLastSeen says when an asset that is missing from the newest snapshot was
// last seen, and nothing for one that is in it.
func writeLastSeen(d *drawer, indent, who string, at time.Time) {
	if !at.IsZero() {
		d.f("%s%sLast seen %s, not in the newest snapshot\n", indent, who, at.UTC().Format(time.RFC3339))
	}
}

func writeUnseenAssets(d *drawer, indent string, assets []findings.UnseenAsset) {
	for _, a := range assets {
		writeLastSeen(d, indent, stripControlChars(string(a.AssetID))+": ", a.LastSeenAt)
	}
}

// writeAccepted marks a finding covered by the acceptance file with who
// accepted it and until when. An exception entry records no name.
func writeAccepted(d *drawer, indent string, f *evaluation.Finding) {
	if !f.IsSuppressed() || f.Suppression == nil {
		return
	}
	s := f.Suppression
	if by := stripControlChars(s.AcknowledgedBy); by != "" {
		d.f("%sACCEPTED by %s (expires: %s)\n", indent, by, s.Expires)
		return
	}
	d.f("%sACCEPTED (no name recorded, expires: %s)\n", indent, s.Expires)
}

func extractMITRE(ref string) string {
	if strings.HasPrefix(ref, "MITRE:") {
		return ref[len("MITRE:"):]
	}
	return ""
}

func shortAssetID(id string) string {
	if idx := strings.LastIndex(id, "/"); idx >= 0 {
		id = id[idx+1:]
	} else if idx := strings.LastIndex(id, ":"); idx >= 0 {
		id = id[idx+1:]
	}
	return stripControlChars(id)
}

func stripControlChars(s string) string {
	clean := make([]byte, 0, len(s))
	for i := range len(s) {
		b := s[i]
		if b >= 0x20 && b != 0x7f {
			clean = append(clean, b)
		}
	}
	if len(clean) == len(s) {
		return s
	}
	return string(clean)
}

func (w *FindingWriter) writeHeader(d *drawer, result *evaluation.ComplianceReport) {
	d.ln("Evaluation Results")
	d.ln("==================")
	d.f("\nRun: %s (max-unsafe: %s)\n",
		result.Run.EvalTime.Format("2006-01-02 15:04:05 UTC"),
		result.Run.MaxUnsafeDuration.String())
	if s := result.Scope.String(); s != "" {
		d.f("Not checked: %s\n", s)
	}
	if s := result.Omitted.String(); s != "" {
		d.f("Left out of this report: %s\n", s)
	}
	d.f("\n")
}

func (w *FindingWriter) writeNoViolationsSummary(d *drawer, withinLimit int) {
	if withinLimit > 0 {
		d.f("No violations yet: %s found an unsafe asset that is still inside its time limit.\n", plural(withinLimit, "check", "checks"))
	} else {
		d.f("No violations found.\n")
	}
	if !env.Demo.IsTrue() {
		d.f("\nNext step: run `stave apply` after remediation snapshots to confirm no regressions.\n")
	}
}

// writeViolationsFromEnriched renders violation output from pre-enriched findings.
// Chain-member findings are promoted to the top with [ATTACK PATH] prefix.
func (w *FindingWriter) writeViolationsFromEnriched(d *drawer, result *evaluation.ComplianceReport, enriched []remediation.Finding) {
	d.ln("Violations")
	d.ln("----------")
	w.writeViolationDomainSummary(d, result)

	if d.err != nil {
		return
	}

	exploitableFindings, oneAwayFindings, reachableFindings := partitionByExploitability(enriched)

	num := 1
	num = w.writeExploitableSection(d, exploitableFindings, num)
	num = w.writeOneAwaySection(d, oneAwayFindings, num, len(exploitableFindings) > 0)
	_ = w.writeReachableSection(d, reachableFindings, num,
		len(exploitableFindings) > 0 || len(oneAwayFindings) > 0)
}

func (w *FindingWriter) writeExploitableSection(d *drawer, findings []remediation.Finding, num int) int {
	for i := range findings {
		w.writeChainMemberFinding(d, num, &findings[i])
		num++
	}
	return num
}

func (w *FindingWriter) writeOneAwaySection(d *drawer, findings []remediation.Finding, num int, needSep bool) int {
	if len(findings) == 0 {
		return num
	}
	if needSep {
		d.f("\n%s\n", strings.Repeat("─", 60))
	}
	for i := range findings {
		w.writeOneAwayFinding(d, num, &findings[i])
		num++
	}
	return num
}

func (w *FindingWriter) writeReachableSection(d *drawer, findings []remediation.Finding, num int, needSep bool) int {
	if len(findings) == 0 {
		return num
	}
	if needSep {
		d.f("\n%s\n", strings.Repeat("─", 60))
	}
	for i := range findings {
		w.writeIsolatedFinding(d, num, &findings[i], needSep)
		num++
	}
	return num
}

func partitionByExploitability(findings []remediation.Finding) (exploitable, oneAway, reachable []remediation.Finding) {
	for i := range findings {
		switch findings[i].Exploitability {
		case evaluation.ExploitabilityExploitable:
			exploitable = append(exploitable, findings[i])
		case evaluation.ExploitabilityOneAway:
			oneAway = append(oneAway, findings[i])
		default:
			reachable = append(reachable, findings[i])
		}
	}
	return
}

func (w *FindingWriter) writeSkippedControls(d *drawer, result *evaluation.ComplianceReport) {
	if !result.HasSkippedControls() {
		return
	}
	d.f("\nSkipped Controls: %d\n", len(result.SkippedControls))
	for _, s := range result.SkippedControls {
		d.f("  - %s: %s\n", s.ControlID, s.Reason)
	}
}

func writeExemptedAssets(d *drawer, enriched *appcontracts.EnrichedResult) {
	if !enriched.HasExemptedAssets() {
		return
	}
	d.f("\nExempted Assets: %d\n", len(enriched.ExemptedAssets))
	for _, s := range enriched.ExemptedAssets {
		d.f("  - %s: %s\n", s.ID, s.Reason)
	}
}

func (w *FindingWriter) writeViolationDomainSummary(d *drawer, result *evaluation.ComplianceReport) {
	domainCounts := CountByDomain(result)
	if len(domainCounts) == 0 {
		return
	}

	d.ln("  By domain:")
	for _, dc := range domainCounts {
		d.f("    - %s: %d", string(dc.Domain), dc.Violations)
		if dc.Undecided > 0 {
			d.f(" (%d undecided)", dc.Undecided)
		}
		d.f("\n")
	}
	d.f("\n")
}

// writeRemediationGroups renders a summary of remediation groups when at least
// one group has more than one contributing control.
func (w *FindingWriter) writeRemediationGroups(d *drawer, enriched []remediation.Finding) {
	h := crypto.NewHasher()
	remediation.PrepareForGrouping(h, h, enriched)
	groups := remediation.BuildGroups(enriched)
	if !hasMultiControlGroup(groups) {
		return
	}
	d.f("\nRemediation Groups\n")
	d.f("------------------\n")
	writeRemediationGroupRows(d, groups)
}

func writeRemediationGroupRows(d *drawer, groups []remediation.Group) {
	for i := range groups {
		group := &groups[i]
		d.f("  %d. %s (%s)\n", i+1, group.AssetID, group.AssetType)
		d.f("     Resolves: %s\n", joinControls(group.ContributingControls))
	}
}

func joinControls(ids []kernel.ControlID) string {
	parts := make([]string, len(ids))
	for i, id := range ids {
		parts[i] = string(id)
	}
	return strings.Join(parts, ", ")
}

// maxIndeterminateDisplay is the default cap on indeterminate findings
// shown in text output. Use --indeterminate-only to see all.
const maxIndeterminateDisplay = 3

// maxIndeterminateAssetsListed caps how many asset names one grouped
// indeterminate row prints before summarising the rest as "+N more".
const maxIndeterminateAssetsListed = 5

// indeterminateGroup is one control that could not be evaluated, with
// every asset it was indeterminate on and the union of missing fields.
type indeterminateGroup struct {
	controlID string
	severity  string
	assets    []string
	missing   []string
	reasons   []string // why inconclusive checks could not decide
}

// groupIndeterminate collapses (control, asset) indeterminate results into
// one group per control, preserving the input order of first appearance
// and de-duplicating assets and missing fields within each group.
func groupIndeterminate(fs []appcontracts.EnrichedFinding) []indeterminateGroup {
	var groups []indeterminateGroup
	index := map[string]int{}
	for i := range fs {
		f := &fs[i]
		id := string(f.ControlID)
		gi, ok := index[id]
		if !ok {
			gi = len(groups)
			index[id] = gi
			groups = append(groups, indeterminateGroup{controlID: id, severity: f.ControlSeverity.String()})
		}
		g := &groups[gi]
		if a := shortAssetID(string(f.AssetID)); !slices.Contains(g.assets, a) {
			g.assets = append(g.assets, a)
		}
		for _, m := range f.MissingFields() {
			if !slices.Contains(g.missing, m) {
				g.missing = append(g.missing, m)
			}
		}
		if r := f.InconclusiveReason; r != "" && !slices.Contains(g.reasons, r) {
			g.reasons = append(g.reasons, r)
		}
	}
	return groups
}

func countUniqueAssets(fs []appcontracts.EnrichedFinding) int {
	seen := map[asset.ID]struct{}{}
	for i := range fs {
		seen[fs[i].AssetID] = struct{}{}
	}
	return len(seen)
}

func plural(n int, one, many string) string {
	if n == 1 {
		return fmt.Sprintf("%d %s", n, one)
	}
	return fmt.Sprintf("%d %s", n, many)
}

// writeWithinLimit lists the assets that are unsafe now but still inside the
// time limit of the control, the first one due on top.
func (w *FindingWriter) writeWithinLimit(d *drawer, items findings.ThresholdItems) {
	if len(items) == 0 {
		return
	}
	assets := map[asset.ID]struct{}{}
	for i := range items {
		assets[items[i].AssetID] = struct{}{}
	}
	d.f("\nWithin limit (%s on %s) — unsafe now, and a violation after the due date\n",
		plural(len(items), "check", "checks"), plural(len(assets), "asset", "assets"))
	d.ln(strings.Repeat("-", 50))
	for i := range items {
		id := stripControlChars(string(items[i].AssetID))
		if !w.Verbose {
			id = shortAssetID(id)
		}
		d.f("  %-44s %s\n", items[i].ControlID, id)
		d.f("             Due %s (first seen unsafe %s, limit %s)\n", items[i].DueAt.UTC().Format(time.RFC3339),
			items[i].FirstUnsafeAt.UTC().Format(time.RFC3339), kernel.FormatDurationHuman(items[i].Threshold))
	}
}

// writeIndeterminate renders the indeterminate section — controls that
// could not be evaluated because required fields were absent from the
// observation snapshot. Each control is listed once, with the assets it
// could not be evaluated on. Text output caps display at
// maxIndeterminateDisplay controls; use --indeterminate-only to see all.
// (JSON output keeps one entry per control and asset.)
func (w *FindingWriter) writeIndeterminate(d *drawer, enriched *appcontracts.EnrichedResult) {
	if !enriched.HasIndeterminateFindings() {
		return
	}
	groups := groupIndeterminate(enriched.IndeterminateFindings)
	total := len(groups)
	d.f("\nIndeterminate (%s on %s) — safety not proven\n",
		plural(total, "control", "controls"),
		plural(countUniqueAssets(enriched.IndeterminateFindings), "asset", "assets"))
	d.ln(strings.Repeat("-", 50))
	limit := total
	if !w.ShowAllIndeterminate && limit > maxIndeterminateDisplay {
		limit = maxIndeterminateDisplay
	}
	for _, g := range groups[:limit] {
		d.f("  %-10s %-44s %s\n", g.severity, g.controlID, assetSummary(g.assets))
		if len(g.missing) > 0 {
			d.f("             Missing: %s\n", strings.Join(g.missing, ", "))
		}
		if len(g.reasons) > 0 {
			d.f("             Undecided: %s\n", strings.Join(g.reasons, "; "))
		}
	}
	if limit < total {
		d.f("  ... and %s (use --indeterminate-only to see all)\n",
			plural(total-limit, "more control", "more controls"))
	}
	d.f("\n  Collect the missing fields (or snapshots close enough together) to convert these to confirmed findings or passes.\n")
}

// writeUnevaluated lists the assets that no control evaluated, one line per
// asset type; Verbose adds the asset IDs.
func (w *FindingWriter) writeUnevaluated(d *drawer, assets []evaluation.UnevaluatedAsset) {
	if len(assets) == 0 {
		return
	}
	byType := map[kernel.AssetType][]string{}
	for _, a := range assets {
		byType[a.AssetType] = append(byType[a.AssetType], string(a.AssetID))
	}
	named := policy.NamedAssetTypes(w.Controls)
	byKind := policy.AssetTypesByKind(w.Controls, w.Snapshots)
	d.f("\nNot evaluated: %s — safety not proven\n", plural(len(assets), "asset", "assets"))
	d.ln(strings.Repeat("-", 50))
	for _, t := range slices.Sorted(maps.Keys(byType)) {
		reason := "its controls read none of the fields it has"
		if !named[t] {
			reason = "no control applies to this type"
			if hint := schemas.AssetTypeHint(string(t), byKind[t]); hint != "" {
				reason += ". " + hint
			}
		}
		ids := byType[t]
		d.f("  %s (%s): %s\n", t, plural(len(ids), "asset", "assets"), reason)
		if w.Verbose {
			slices.Sort(ids) // sanitized IDs must not keep the order of the real ones
			for _, id := range ids {
				d.f("    %s\n", id)
			}
		}
	}
}

// writeUnlistedKinds lists the kinds that no control asks for, with the assets
// that have them and what is expected instead.
func (w *FindingWriter) writeUnlistedKinds(d *drawer, kinds []evaluation.UnlistedKind) {
	if len(kinds) == 0 {
		return
	}
	assets := map[string][]string{}
	for _, k := range kinds {
		line := fmt.Sprintf("%s has %s %q, expected %s", k.AssetType, k.Field, k.Value, strings.Join(k.Expected, " or "))
		id := string(k.AssetID)
		if !w.Verbose {
			id = shortAssetID(id)
		}
		assets[line] = append(assets[line], id)
	}
	d.f("\nWrong kind: %s — controls that depend on it are undecided\n", plural(len(kinds), "value", "values"))
	d.ln(strings.Repeat("-", 50))
	for _, line := range slices.Sorted(maps.Keys(assets)) {
		d.f("  %s: %s\n", line, assetSummary(assets[line]))
	}
}

// writeUnreadPolicies names the IAM policies that are there but can't be read.
func (w *FindingWriter) writeUnreadPolicies(d *drawer, policies []evaluation.UnreadPolicy) {
	if len(policies) == 0 {
		return
	}
	d.f("\nCan't be read: %s — role chains and permissions that depend on them are missing\n", plural(len(policies), "IAM policy", "IAM policies"))
	d.ln(strings.Repeat("-", 50))
	for _, p := range policies {
		d.f("  %s: %s\n", p.AssetID, p.Field)
	}
	d.ln("  Correct them in the snapshot, or collect it again.")
}

// assetSummary renders a group's assets: the name alone for one asset,
// otherwise "N assets: a, b, c" truncated after maxIndeterminateAssetsListed.
func assetSummary(assets []string) string {
	if len(assets) == 1 {
		return assets[0]
	}
	shown := assets
	extra := ""
	if len(shown) > maxIndeterminateAssetsListed {
		extra = fmt.Sprintf(", +%d more", len(shown)-maxIndeterminateAssetsListed)
		shown = shown[:maxIndeterminateAssetsListed]
	}
	return fmt.Sprintf("%d assets: %s%s", len(assets), strings.Join(shown, ", "), extra)
}

// hasMultiControlGroup reports whether some group fixes more than one control.
func hasMultiControlGroup(groups []remediation.Group) bool {
	for i := range groups {
		if len(groups[i].ContributingControls) > 1 {
			return true
		}
	}
	return false
}
