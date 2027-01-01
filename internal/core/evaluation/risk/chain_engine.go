package risk

import (
	"cmp"
	"maps"
	"slices"
	"strings"

	"github.com/sufield/stave/internal/core/asset"
	policy "github.com/sufield/stave/internal/core/controldef"
	findingsdata "github.com/sufield/stave/internal/core/findings"
	"github.com/sufield/stave/internal/core/kernel"
)

// FailingControl is a (control, asset) pair for a detected violation.
// Used as input to chain and attack-stage analysis to preserve asset context.
// Stays in risk/ as a chain-engine input type — it isn't carried on
// report.Assessment, so it doesn't migrate to findings/.
type FailingControl struct {
	ControlID kernel.ControlID
	AssetID   asset.ID
}

// ScopeResolver returns the value at the given property path on the
// asset identified by assetID. The second return is false when the
// asset is unknown or the path resolves to an empty / non-scalar
// value. The chain engine treats false the same as ScopeField unset
// for that one (asset, chain) pair: the failing control falls back to
// asset.ID grouping.
type ScopeResolver func(assetID asset.ID, path string) (string, bool)

// chainBuckets is the per-chain accumulator built during the
// failure walk. Held as a slice indexed by chain index so chains
// that never fire pay only the nil-check at emission time, not the
// per-chain map allocation.
type chainBuckets struct {
	byScope         map[string]map[kernel.ControlID]struct{}
	assetsByScope   map[string]map[asset.ID]struct{}
	resolvedByScope map[string]struct{}
}

// hasResolvedScope reports whether the chain uses scope grouping and the
// bucket scope was successfully resolved (rather than falling back to asset.ID).
func (b *chainBuckets) hasResolvedScope(scope string, chain *policy.ChainDefinition) bool {
	if b == nil || !chain.IsScopeGrouped() {
		return false
	}
	_, ok := b.resolvedByScope[scope]
	return ok
}

// has reports whether the control is in the bucket of that scope.
func (b *chainBuckets) has(scope string, id kernel.ControlID) bool {
	if b == nil {
		return false
	}
	_, ok := b.byScope[scope][id]
	return ok
}

// DetectChains checks each chain definition: a chain fires only when
// enough of its member controls fail within a single grouping bucket.
// The grouping bucket is asset.ID by default; when the chain declares
// ScopeField, it is the resolved value of that property path on each
// failing asset (e.g. user_pool_id reuniting per-trigger Cognito
// ghost findings that surface on distinct asset.IDs).
//
// failures is the set of (control, asset) pairs with active violations.
// chains is the catalog of chain definitions to check.
// controlLookup maps control IDs to their definitions (attack stage,
// blast multiplier).
// scopeResolver may be nil; when nil, every chain falls back to
// asset.ID grouping regardless of ScopeField.
//
// Algorithm: build a control→chains inverted index once, walk
// failures exactly once, route each failure into per-chain
// per-scope buckets. The earlier shape iterated chains and scanned
// the full failure slice per chain — O(chains × failures). The
// inverted-index form is O(Σ |chain.ControlIDs|) for the index
// build plus O(failures × avg_chains_per_control) for the walk —
// roughly fan-out 1-3 chains per control, so essentially O(failures)
// in practice. The terminal sort guarantees the original
// determinism contract regardless of the new map-iteration order.
func DetectChains(
	failures []FailingControl,
	chains []policy.ChainDefinition,
	controlLookup map[kernel.ControlID]*policy.ControlDefinition,
	scopeResolver ScopeResolver,
) []findingsdata.CompoundFinding {
	buckets := bucketFailuresByChain(failures, chains, scopeResolver)

	// Emit findings: iterate chains in catalog order (so iteration
	// order is stable for the few cases where the terminal sort is
	// a no-op — single chain, single scope), skipping chains with
	// no buckets.
	var findings []findingsdata.CompoundFinding
	for i := range chains {
		b := buckets[i]
		if b == nil {
			continue
		}
		chain := &chains[i]
		for scope, scopeFailing := range b.byScope {
			if finding, ok := emitChainFinding(chain, scope, scopeFailing, b, controlLookup); ok {
				findings = append(findings, finding)
			}
		}
	}

	// Sort by (chain id, scope id, asset id) so the output is deterministic
	// across runs. Both the inner failure walk above and the bucket
	// emission iterate maps with randomised order, so the sort is the
	// foundational source of determinism for chain_findings output.
	slices.SortFunc(findings, func(a, b findingsdata.CompoundFinding) int {
		if c := cmp.Compare(string(a.ChainID), string(b.ChainID)); c != 0 {
			return c
		}
		if c := cmp.Compare(a.ScopeID, b.ScopeID); c != 0 {
			return c
		}
		return cmp.Compare(string(a.AssetID), string(b.AssetID))
	})

	return findings
}

func bucketFailure(f *FailingControl, buckets []*chainBuckets, ci int, scope string, resolved bool) {
	b := buckets[ci]
	if b == nil {
		b = &chainBuckets{
			byScope:         make(map[string]map[kernel.ControlID]struct{}),
			assetsByScope:   make(map[string]map[asset.ID]struct{}),
			resolvedByScope: make(map[string]struct{}),
		}
		buckets[ci] = b
	}
	if b.byScope[scope] == nil {
		b.byScope[scope] = make(map[kernel.ControlID]struct{})
		b.assetsByScope[scope] = make(map[asset.ID]struct{})
	}
	b.byScope[scope][f.ControlID] = struct{}{}
	b.assetsByScope[scope][f.AssetID] = struct{}{}
	if resolved {
		b.resolvedByScope[scope] = struct{}{}
	}
}

// emitChainFinding turns one (chain, scope, bucket) into a
// CompoundFinding when the failing-control count meets the chain's
// escalation threshold. Returns (zero, false) when the threshold
// is not met so the caller can skip silently.
//
// Extracted from the body of DetectChains so the new index-driven
// loop reads as data-flow (build index, walk failures, emit), with
// the per-bucket bookkeeping isolated here.
func emitChainFinding(
	chain *policy.ChainDefinition,
	scope string,
	scopeFailing map[kernel.ControlID]struct{},
	b *chainBuckets,
	controlLookup map[kernel.ControlID]*policy.ControlDefinition,
) (findingsdata.CompoundFinding, bool) {
	var failing []kernel.ControlID
	var holding []kernel.ControlID
	for _, cid := range chain.ControlIDs {
		if _, ok := scopeFailing[cid]; ok {
			failing = append(failing, cid)
		} else {
			holding = append(holding, cid)
		}
	}

	if len(failing) < chain.EscalationThreshold || slices.ContainsFunc(holding, chain.Requires) {
		return findingsdata.CompoundFinding{}, false
	}

	stages := collectStages(failing, controlLookup)

	narrative := buildNarrative(chain, failing)
	contributing := sortedAssetIDs(b.assetsByScope[scope])

	representativeAsset := contributing[0] // deterministic via sort
	finding := findingsdata.CompoundFinding{
		FindingID:         findingsdata.StableChainFindingID(chain.ID, representativeAsset, scope),
		ChainID:           chain.ID,
		AssetID:           representativeAsset,
		Description:       chain.Description,
		ControlsFailing:   failing,
		MissingSafeguards: holding,
		Severity:          chain.CompoundSeverity,
		Narrative:         narrative,
		AttackStages:      stages,
		Assets:            contributing,

		EscalationThreshold: chain.EscalationThreshold,
	}
	for _, cid := range chain.RequiredControls {
		if controlLookup[cid].IsMarker() {
			finding.RequiredFacts = append(finding.RequiredFacts, cid)
		} else {
			finding.RequiredFixes = append(finding.RequiredFixes, cid)
		}
	}
	// ContributingAssets and ScopeID/ScopeField surface only on
	// scope-grouped chains. For legacy asset.ID-grouped chains every
	// contributing asset.ID equals AssetID, so the slice would
	// duplicate AssetID — and adding it unconditionally would churn
	// every chain golden in the repo. Emit only when scope_field
	// actually drove grouping.
	if b.hasResolvedScope(scope, chain) {
		finding.ScopeID = scope
		finding.ScopeField = chain.ScopeField
		finding.ContributingAssets = contributing
	}
	return finding, true
}

// canResolveScopeField reports whether the chain specifies a ScopeField and
// a resolver is available to evaluate it.
// collectStages returns the sorted attack stages of the failing controls.
func collectStages(failing []kernel.ControlID, controlLookup map[kernel.ControlID]*policy.ControlDefinition) []kernel.AttackStage {
	stageSet := make(map[kernel.AttackStage]struct{})
	for _, cid := range failing {
		if ctl, ok := controlLookup[cid]; ok {
			if stage := ctl.AttackStage(); stage != "" {
				stageSet[stage] = struct{}{}
			}
		}
	}
	stages := make([]kernel.AttackStage, 0, len(stageSet))
	for s := range stageSet {
		stages = append(stages, s)
	}
	slices.SortFunc(stages, func(a, b kernel.AttackStage) int {
		return cmp.Compare(string(a), string(b))
	})
	return stages
}

func canResolveScopeField(chain *policy.ChainDefinition, resolver ScopeResolver) bool {
	return chain.HasScopeField() && resolver != nil
}

// accountField is the property that chains with scope account join on.
const accountField = "account_id"

// groupingKey returns the scope value to use when bucketing one failing
// control under a chain, plus a flag indicating whether the value came
// from the resolver (true) or from the asset.ID fallback (false). When
// the chain declares ScopeField and the resolver returns a non-empty
// value, that value is the key and resolved=true; otherwise the
// asset.ID is used and resolved=false. The asset.ID fallback also
// applies when the resolver is nil — defensive for tests and any caller
// that has no asset properties at hand.
//
// scope: account does the same: an asset without account_id is its own
// group, because one asset is in one account, whichever that is.
func groupingKey(chain *policy.ChainDefinition, assetID asset.ID, resolver ScopeResolver) (string, bool) {
	if chain.Scope.IsGlobal() {
		return "__global__", true
	}
	if canResolveScopeField(chain, resolver) {
		if v, ok := resolver(assetID, chain.ScopeField); ok && v != "" {
			return v, true
		}
		return string(assetID), false
	}
	if chain.Scope.IsAccount() && resolver != nil {
		if v, ok := resolver(assetID, accountField); ok && v != "" {
			return v, true
		}
	}
	return string(assetID), false
}

// sortedAssetIDs returns the keys of the set in lexical order so chain
// findings are deterministic across runs.
func sortedAssetIDs(set map[asset.ID]struct{}) []asset.ID {
	out := make([]asset.ID, 0, len(set))
	for id := range set {
		out = append(out, id)
	}
	slices.SortFunc(out, func(a, b asset.ID) int {
		return cmp.Compare(string(a), string(b))
	})
	return out
}

// DetectNearMisses finds chains that are exactly one control short of
// firing. Uses the same bucket-building algorithm as DetectChains.
func DetectNearMisses(
	failures []FailingControl,
	chains []policy.ChainDefinition,
	controlLookup map[kernel.ControlID]*policy.ControlDefinition,
	scopeResolver ScopeResolver,
) []findingsdata.NearMissChain {
	buckets := bucketFailuresByChain(failures, chains, scopeResolver)

	var nearMisses []findingsdata.NearMissChain
	for i := range chains {
		b := buckets[i]
		if b == nil {
			continue
		}
		nearMisses = append(nearMisses, chainNearMisses(&chains[i], b, controlLookup)...)
	}

	slices.SortFunc(nearMisses, func(a, b findingsdata.NearMissChain) int {
		if c := cmp.Compare(string(a.ChainID), string(b.ChainID)); c != 0 {
			return c
		}
		if c := cmp.Compare(a.ScopeID, b.ScopeID); c != 0 {
			return c
		}
		return cmp.Compare(string(a.MissingControl), string(b.MissingControl))
	})
	return nearMisses
}

func chainNearMisses(chain *policy.ChainDefinition, b *chainBuckets, controlLookup map[kernel.ControlID]*policy.ControlDefinition) []findingsdata.NearMissChain {
	var out []findingsdata.NearMissChain
	for scope, scopeFailing := range b.byScope {
		var failing, notFailing []kernel.ControlID
		for _, cid := range chain.ControlIDs {
			if _, ok := scopeFailing[cid]; ok {
				failing = append(failing, cid)
			} else {
				notFailing = append(notFailing, cid)
			}
		}
		// Only these controls complete the chain by failing. When a required
		// one is missing, that is the only candidate.
		var candidates []kernel.ControlID
		for _, cid := range notFailing {
			if chain.Requires(cid) {
				candidates = append(candidates, cid)
			}
		}
		switch {
		case len(candidates) > 1:
			continue
		case len(candidates) == 1:
			// Without its required fact (a marker), the chain does not apply.
			if len(failing) < chain.EscalationThreshold-1 || controlLookup[candidates[0]].IsMarker() {
				continue
			}
		case len(failing) == chain.EscalationThreshold-1:
			candidates = notFailing
		}
		if len(candidates) > 0 {
			assets := sortedAssetIDs(b.assetsByScope[scope])
			for _, missing := range candidates {
				out = append(out, findingsdata.NearMissChain{
					ChainID:         chain.ID,
					Description:     chain.Description,
					ControlsFailing: failing,
					MissingControl:  missing,
					Severity:        chain.CompoundSeverity,
					ScopeID:         scope,
					Assets:          assets,
				})
			}
		}
	}
	return out
}

// SetMissingControlStates says, for each near miss, whether its missing
// control is known to hold in the chain's scope. A control that did not fail
// is not a safeguard by itself: it may have had no data to judge, or no asset
// to judge, or an asset that is unsafe but still inside the time limit. One such
// asset is enough; undecided comes before within limit.
//
// passed, undecided and withinLimit are the control/asset pairs in that state.
func SetMissingControlStates(
	nearMisses []findingsdata.NearMissChain,
	chains []policy.ChainDefinition,
	passed, undecided, withinLimit []FailingControl,
	scopeResolver ScopeResolver,
) {
	if len(nearMisses) == 0 {
		return
	}
	passedByChain := bucketFailuresByChain(passed, chains, scopeResolver)
	undecidedByChain := bucketFailuresByChain(undecided, chains, scopeResolver)
	withinByChain := bucketFailuresByChain(withinLimit, chains, scopeResolver)
	chainIndex := make(map[kernel.ChainID]int, len(chains))
	for i := range chains {
		chainIndex[chains[i].ID] = i
	}
	for i := range nearMisses {
		nm := &nearMisses[i]
		ci, ok := chainIndex[nm.ChainID]
		switch {
		case ok && undecidedByChain[ci].has(nm.ScopeID, nm.MissingControl):
			nm.MissingControlState = findingsdata.MissingControlUndecided
		case ok && withinByChain[ci].has(nm.ScopeID, nm.MissingControl):
			nm.MissingControlState = findingsdata.MissingControlWithinLimit
		case ok && passedByChain[ci].has(nm.ScopeID, nm.MissingControl):
			nm.MissingControlState = findingsdata.MissingControlHolding
		default:
			nm.MissingControlState = findingsdata.MissingControlNotEvaluated
		}
	}
}

// DetectUncheckedChains finds the chains that did not fire in a scope only
// because data is missing: at least one control fails there, failing plus
// undecided controls reach the threshold, and no required control is known not
// to fail. undecided maps each undecided control/asset pair to the fields it
// lacks. A chain that may have fired on resources without the field that links
// them (scope_field, or account_id for scope account) is listed once, with
// that field.
func DetectUncheckedChains(
	failures []FailingControl,
	undecided map[FailingControl][]string,
	chains []policy.ChainDefinition,
	scopeResolver ScopeResolver,
) []findingsdata.UncheckedChain {
	failingByChain := bucketFailuresByChain(failures, chains, scopeResolver)
	undecidedByChain := bucketFailuresByChain(slices.Collect(maps.Keys(undecided)), chains, scopeResolver)
	var out []findingsdata.UncheckedChain
	for i := range chains {
		if failingByChain[i] == nil || undecidedByChain[i] == nil {
			continue
		}
		for scope := range failingByChain[i].byScope {
			if u, fired, mayFire := checkChain(&chains[i], failingByChain[i], undecidedByChain[i], undecided, scope); mayFire && !fired {
				u.ScopeID = scope
				out = append(out, u)
			}
		}
	}
	out = append(out, uncheckedWithoutLink(failures, undecided, chains, scopeResolver, failingByChain, undecidedByChain)...)
	slices.SortFunc(out, func(a, b findingsdata.UncheckedChain) int {
		return cmp.Or(cmp.Compare(a.ChainID, b.ChainID), cmp.Compare(a.ScopeID, b.ScopeID))
	})
	return out
}

// ChainRules returns the rules that a later comparison needs: of the chains
// that fired, and of those that would have fired if their failing resources
// belonged together. The latter show that a chain is gone because its
// resources were separated, not because its rule changed.
func ChainRules(failures []FailingControl, chains []policy.ChainDefinition, fired []findingsdata.CompoundFinding) []findingsdata.ChainRule {
	failing := map[kernel.ControlID]bool{}
	for _, f := range failures {
		failing[f.ControlID] = true
	}
	holds := func(id kernel.ControlID) bool { return !failing[id] }
	var out []findingsdata.ChainRule
	for i := range chains {
		c := &chains[i]
		separated := linkField(c) != "" && !slices.ContainsFunc(c.RequiredControls, holds) &&
			len(slices.DeleteFunc(slices.Clone(c.ControlIDs), holds)) >= c.EscalationThreshold
		if separated || slices.ContainsFunc(fired, func(f findingsdata.CompoundFinding) bool { return f.ChainID == c.ID }) {
			out = append(out, findingsdata.NewChainRule(c))
		}
	}
	slices.SortFunc(out, func(a, b findingsdata.ChainRule) int { return cmp.Compare(a.ChainID, b.ChainID) })
	return out
}

// noLink groups the resources without the field that links them. No value of
// such a field looks like it.
const noLink = "\x00"

// uncheckedWithoutLink finds the chains that may have fired if the resources
// without the linking field belonged together, or to a group that is known. It
// says so once per chain, and names no group, because nothing shows which one
// it is. failingByChain and undecidedByChain are the groups as they are.
func uncheckedWithoutLink(
	failures []FailingControl,
	undecided map[FailingControl][]string,
	chains []policy.ChainDefinition,
	scopeResolver ScopeResolver,
	failingByChain, undecidedByChain []*chainBuckets,
) []findingsdata.UncheckedChain {
	if scopeResolver == nil {
		return nil
	}
	key := func(ci int, f *FailingControl) (string, bool) {
		chain, failing, unsure := &chains[ci], failingByChain[ci], undecidedByChain[ci]
		scope, resolved := groupingKey(chain, f.AssetID, scopeResolver)
		namedByID := failing.isLink(scope) || unsure.isLink(scope)
		if resolved || linkField(chain) == "" || chain.IsLinkedByID(f.ControlID) || namedByID {
			return scope, resolved
		}
		// A resource that is enough for the chain by itself needs no link.
		if _, _, mayFire := checkChain(chain, failing, unsure, undecided, scope); mayFire {
			return scope, false
		}
		return noLink, false
	}
	failingByChain = bucketBy(failures, chains, key)
	undecidedByChain = bucketBy(slices.Collect(maps.Keys(undecided)), chains, key)
	var out []findingsdata.UncheckedChain
	for i := range chains {
		chain, failing, unsure := &chains[i], failingByChain[i], undecidedByChain[i]
		if linkField(chain) == "" {
			continue
		}
		candidates := [][]string{{noLink}}
		for _, scope := range knownScopes(failing, unsure) {
			// Skip a group that the chain fired in or is already listed for.
			if _, _, mayFire := checkChain(chain, failing, unsure, undecided, scope); !mayFire {
				candidates = append(candidates, []string{noLink, scope})
			}
		}
		for _, scopes := range candidates {
			u, _, mayFire := checkChain(chain, failing, unsure, undecided, scopes...)
			if !mayFire {
				continue
			}
			u.MissingFields = append(u.MissingFields, linkField(chain))
			slices.Sort(u.MissingFields)
			u.MissingFields = slices.Compact(u.MissingFields)
			out = append(out, u)
			break
		}
	}
	return out
}

// linkField returns the property that links the resources of a chain, or ""
// for a chain that needs none.
func linkField(chain *policy.ChainDefinition) string {
	switch {
	case chain.Scope.IsGlobal():
		return ""
	case chain.HasScopeField():
		return strings.TrimPrefix(chain.ScopeField, "properties.")
	case chain.Scope.IsAccount():
		return accountField
	}
	return ""
}

// isLink reports whether a resource has scope as the value of its scope_field.
func (b *chainBuckets) isLink(scope string) bool {
	if b == nil {
		return false
	}
	_, ok := b.resolvedByScope[scope]
	return ok
}

// knownScopes returns the sorted scopes of the buckets, without noLink.
func knownScopes(buckets ...*chainBuckets) []string {
	var out []string
	for _, b := range buckets {
		if b != nil {
			out = slices.AppendSeq(out, maps.Keys(b.byScope))
		}
	}
	slices.Sort(out)
	return slices.DeleteFunc(slices.Compact(out), func(s string) bool { return s == noLink })
}

// checkChain looks at a chain in scopes, taken as one. mayFire: a control
// fails, failing plus undecided controls reach the threshold, and no required
// control is known to hold. fired: it did, without the undecided ones.
func checkChain(
	chain *policy.ChainDefinition,
	failing, undecided *chainBuckets,
	missing map[FailingControl][]string,
	scopes ...string,
) (u findingsdata.UncheckedChain, fired, mayFire bool) {
	u = findingsdata.UncheckedChain{ChainID: chain.ID, Severity: chain.CompoundSeverity, ControlsUndecided: []kernel.ControlID{}}
	requiredHolds, requiredUndecided := false, false
	for _, cid := range chain.ControlIDs {
		in := func(b *chainBuckets) bool {
			return slices.ContainsFunc(scopes, func(scope string) bool { return b.has(scope, cid) })
		}
		switch {
		case in(failing):
			u.ControlsFailing = append(u.ControlsFailing, cid)
		case in(undecided):
			requiredUndecided = requiredUndecided || chain.Requires(cid)
			u.ControlsUndecided = append(u.ControlsUndecided, cid)
			for _, scope := range scopes {
				for id := range undecided.assetsByScope[scope] {
					u.MissingFields = append(u.MissingFields, missing[FailingControl{ControlID: cid, AssetID: id}]...)
				}
			}
		case chain.Requires(cid):
			requiredHolds = true
		}
	}
	slices.Sort(u.MissingFields)
	u.MissingFields = slices.Compact(u.MissingFields)
	fired = len(u.ControlsFailing) >= chain.EscalationThreshold && !requiredHolds && !requiredUndecided
	mayFire = len(u.ControlsFailing) > 0 && !requiredHolds && len(u.ControlsFailing)+len(u.ControlsUndecided) >= chain.EscalationThreshold
	return u, fired, mayFire
}

func bucketFailuresByChain(
	failures []FailingControl,
	chains []policy.ChainDefinition,
	scopeResolver ScopeResolver,
) []*chainBuckets {
	return bucketBy(failures, chains, func(ci int, f *FailingControl) (string, bool) {
		return groupingKey(&chains[ci], f.AssetID, scopeResolver)
	})
}

// bucketBy groups failures by chain and by the scope that key returns, with
// whether a property gave that scope.
func bucketBy(failures []FailingControl, chains []policy.ChainDefinition, key func(ci int, f *FailingControl) (string, bool)) []*chainBuckets {
	controlToChains := make(map[kernel.ControlID][]int, len(chains))
	for i := range chains {
		for _, cid := range chains[i].ControlIDs {
			controlToChains[cid] = append(controlToChains[cid], i)
		}
	}

	buckets := make([]*chainBuckets, len(chains))
	for j := range failures {
		f := &failures[j]
		for _, ci := range controlToChains[f.ControlID] {
			scope, resolved := key(ci, f)
			bucketFailure(f, buckets, ci, scope, resolved)
		}
	}
	return buckets
}

func buildNarrative(chain *policy.ChainDefinition, failing []kernel.ControlID) string {
	ids := make([]string, len(failing))
	for i, id := range failing {
		ids[i] = string(id)
	}
	return chain.Description + " Failing: " + strings.Join(ids, ", ") + "."
}

// AnnotateDependencies post-processes DetectChains output: for each
// finding whose chain declares implicit_dependencies, resolve each
// dependency via the supplied resolver and attach diagnostics. When
// resolver is nil, all dependencies resolve as RanOK (backward-
// compatible no-op). A source the resolver does not recognize
// (DependencyUnknown) attaches nothing: diagnostics state that the
// upstream did not run, and Stave cannot claim that about a source it
// does not track.
func AnnotateDependencies(
	findings []findingsdata.CompoundFinding,
	chains []policy.ChainDefinition,
	resolver policy.DependencyResolver,
) []findingsdata.CompoundFinding {
	if resolver == nil || len(findings) == 0 {
		return findings
	}

	chainByID := make(map[kernel.ChainID]*policy.ChainDefinition, len(chains))
	for i := range chains {
		chainByID[chains[i].ID] = &chains[i]
	}

	for i := range findings {
		f := &findings[i]
		chain := chainByID[f.ChainID]
		if chain != nil && len(chain.ImplicitDependencies) > 0 {
			annotateFindingDependencies(f, chain, resolver)
		}
	}
	return findings
}

func annotateFindingDependencies(f *findingsdata.CompoundFinding, chain *policy.ChainDefinition, resolver policy.DependencyResolver) {
	for _, dep := range chain.ImplicitDependencies {
		status := resolver.Status(dep.Source)
		switch dep.Fallback {
		case policy.FallbackFailClosed:
			if status == policy.DependencyNotRun || status == policy.DependencyRanEmpty {
				if dep.Diagnostic != "" {
					f.DependencyDiagnostics = append(f.DependencyDiagnostics, dep.Diagnostic)
				}
			}
		case policy.FallbackCrossValidate:
			if (status == policy.DependencyNotRun || status == policy.DependencyRanEmpty) && dep.Diagnostic != "" {
				f.DependencyDiagnostics = append(f.DependencyDiagnostics, dep.Diagnostic)
			}
		case policy.FallbackFailOpen:
		}
	}
}
