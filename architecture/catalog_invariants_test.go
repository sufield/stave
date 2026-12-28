package architecture_test

// Catalog structural invariants discovered by bounded model checking
// (formal/catalog.als, formal/catalog-checks.als) and confirmed against
// the real catalog. Each test encodes one Alloy finding; see
// docs-internal/alloy-findings.md for the full analysis.
//
// These are stubs — they load the catalog and check the invariant but
// do NOT fix violations. When a stub fails, the output names the
// offending controls/chains/fields so the catalog author can triage.

import (
	"slices"
	"strings"
	"testing"

	builtin "github.com/sufield/stave/internal/adapters/controls/builtin"
	yamladapter "github.com/sufield/stave/internal/adapters/controls/yaml"
	"github.com/sufield/stave/internal/adapters/predicate"
	"github.com/sufield/stave/internal/collectorcontract"
	"github.com/sufield/stave/internal/controldata"
	policy "github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/internal/core/kernel"
	corepredicate "github.com/sufield/stave/internal/core/predicate"
)

func loadCatalog(t *testing.T) ([]policy.ControlDefinition, []policy.ChainDefinition) {
	t.Helper()

	store := builtin.NewControlStore(controldata.FS, "embedded",
		builtin.WithAliasResolver(predicate.ResolverFunc()))
	controls, err := store.All()
	if err != nil {
		t.Fatalf("load controls: %v", err)
	}

	// Test runs from the architecture/ directory; chains are at repo root.
	chains, err := yamladapter.LoadChains("../internal/chains", nil)
	if err != nil {
		t.Fatalf("load chains: %v", err)
	}
	if len(chains) == 0 {
		t.Fatal("no chains loaded — check path")
	}

	return controls, chains
}

// "present, or equal to true" also fires on false: present already holds.
// The same goes for any test next to present on one field in an any block.
func TestNoPresentBesideAnotherTest(t *testing.T) {
	bad := policy.UnsafePredicate{Any: []policy.PredicateRule{
		{Field: corepredicate.NewFieldPath("properties.a"), Op: corepredicate.OpEq, Value: policy.Bool(true)},
		{Any: []policy.PredicateRule{{Field: corepredicate.NewFieldPath("properties.a"), Op: corepredicate.OpPresent}}},
	}}
	if got := presentBesideAnotherTest(bad); !slices.Equal(got, []string{"properties.a"}) {
		t.Fatalf("the check found %v in a predicate with the pattern, want [properties.a]", got)
	}
	controls, _ := loadCatalog(t)
	for _, ctl := range controls {
		for _, field := range presentBesideAnotherTest(ctl.UnsafePredicate) {
			t.Errorf("%s: %s is tested with present and with another operator in one any block, so the other test has no effect. Remove present", ctl.ID, field)
		}
	}
}

// presentBesideAnotherTest returns the fields that one any block tests with
// present and with something else. An any block directly inside another one is
// the same block.
func presentBesideAnotherTest(p policy.UnsafePredicate) []string {
	var out []string
	var flat func(rules []policy.PredicateRule) []policy.PredicateRule
	flat = func(rules []policy.PredicateRule) []policy.PredicateRule {
		var all []policy.PredicateRule
		for _, r := range rules {
			if r.Field.String() != "" {
				all = append(all, r)
			}
			all = append(all, flat(r.Any)...)
		}
		return all
	}
	check := func(rules []policy.PredicateRule) {
		present, tests := map[string]bool{}, map[string]int{}
		for _, r := range flat(rules) {
			tests[r.Field.String()]++
			if r.Op == corepredicate.OpPresent {
				present[r.Field.String()] = true
			}
		}
		for field := range present {
			if tests[field] > 1 {
				out = append(out, field)
			}
		}
	}
	check(p.Any)
	p.Walk(func(r policy.PredicateRule) { check(r.Any) })
	slices.Sort(out)
	return slices.Compact(out)
}

// F1: Every property path a control reads should exist in the collector contract.
func TestNoGhostPropertyPaths(t *testing.T) {
	controls, _ := loadCatalog(t)

	contract, err := collectorcontract.Load()
	if err != nil {
		t.Fatalf("load contract: %v", err)
	}
	contracted := contract.FieldIndex()

	var ghosts int
	for _, ctl := range controls {
		ctl.UnsafePredicate.Walk(func(r policy.PredicateRule) {
			field := r.Field.String()
			if field == "" {
				return
			}
			// Contract fields use bare paths; predicate fields carry a properties. prefix
			field = strings.TrimPrefix(field, "properties.")
			if _, ok := contracted[field]; !ok {
				ghosts++
				if ghosts <= 20 {
					t.Errorf("ghost: control %s reads uncontracted field %q", ctl.ID, field)
				}
			}
		})
	}
	if ghosts > 20 {
		t.Errorf("... and %d more ghost property paths", ghosts-20)
	}
	if ghosts > 0 {
		t.Errorf("total: %d property paths not in collector contract", ghosts)
	}
}

// F2: Every contracted field should be consumed by at least one control.
func TestNoOrphanContractFields(t *testing.T) {
	contract, err := collectorcontract.Load()
	if err != nil {
		t.Fatalf("load contract: %v", err)
	}

	var orphans int
	for _, entry := range contract.Entries {
		if len(entry.Consumers) == 0 {
			orphans++
			if orphans <= 20 {
				t.Errorf("orphan contract field %q has no consumers", entry.Field)
			}
		}
	}
	if orphans > 20 {
		t.Errorf("... and %d more orphan contract fields", orphans-20)
	}
	if orphans > 0 {
		t.Errorf("total: %d contract fields with zero consumers", orphans)
	}
}

// F3: Chain compound_severity >= max(member control severities).
func TestCompoundSeverityEscalates(t *testing.T) {
	controls, chains := loadCatalog(t)

	ctlIndex := make(map[string]*policy.ControlDefinition, len(controls))
	for i := range controls {
		ctlIndex[string(controls[i].ID)] = &controls[i]
	}

	var violations int
	for _, ch := range chains {
		var maxSev policy.Severity
		for _, cid := range ch.ControlIDs {
			if ctl, ok := ctlIndex[string(cid)]; ok {
				if ctl.Severity > maxSev {
					maxSev = ctl.Severity
				}
			}
		}
		if ch.CompoundSeverity < maxSev {
			violations++
			if violations <= 10 {
				t.Errorf("chain %s: compound_severity=%v < max_member=%v",
					ch.ID, ch.CompoundSeverity, maxSev)
			}
		}
	}
	if violations > 10 {
		t.Errorf("... and %d more compound severity violations", violations-10)
	}
	if violations > 0 {
		t.Errorf("total: %d chains with compound_severity < max member severity", violations)
	}
}

// F5: No control of an asset-scoped chain is dead weight: each can fail on an
// asset type on which the chain can fire. The others may be a choice.
func TestNoDeadAssetScopedChains(t *testing.T) {
	controls, chains := loadCatalog(t)

	ctlIndex := make(map[string]*policy.ControlDefinition, len(controls))
	for i := range controls {
		ctlIndex[string(controls[i].ID)] = &controls[i]
	}

	for _, ch := range chains {
		if ch.Scope != "" && ch.Scope != policy.ScopeAsset {
			continue
		}

		// Every control must be able to count: on some asset type it fits, all
		// required controls fit too, and enough others to fire.
		fits := func(id kernel.ControlID, assetType kernel.AssetType) bool {
			ctl := ctlIndex[string(id)]
			return ctl == nil || len(ctl.ApplicableAssetTypes) == 0 || slices.Contains(ctl.ApplicableAssetTypes, assetType)
		}
		types := []kernel.AssetType{""} // fits only controls for every type
		for _, id := range ch.ControlIDs {
			if ctl := ctlIndex[string(id)]; ctl != nil {
				types = append(types, ctl.ApplicableAssetTypes...)
			}
		}
		for _, id := range ch.ControlIDs {
			if !slices.ContainsFunc(types, func(assetType kernel.AssetType) bool {
				n := 0
				for _, other := range ch.ControlIDs {
					if fits(other, assetType) {
						n++
					} else if slices.Contains(ch.RequiredControls, other) {
						return false
					}
				}
				return fits(id, assetType) && n >= ch.EscalationThreshold
			}) {
				t.Errorf("chain %s: no asset type lets %s count with enough of the other controls", ch.ID, id)
			}
		}
	}
}

// F6: Every chain precondition should appear in some chain's postconditions,
// unless it is an environmental assumption (observable from collector data,
// not established by a chain).
func TestPreconditionsSatisfiable(t *testing.T) {
	_, chains := loadCatalog(t)

	// Environmental assumptions: conditions the evaluation engine observes
	// from collector data rather than capabilities a chain establishes.
	// All 17 unsatisfied preconditions from Alloy analysis are environmental.
	environmental := map[string]bool{
		"account_closure":                        true,
		"az_failure":                             true,
		"bucket_name_available_for_registration": true,
		"cloudfront_origin_configured":           true,
		"cross_account_access":                   true,
		"cross_account_destination_configured":   true,
		"eks_namespace_access":                   true,
		"internet_access":                        true,
		"kms_encryption_configured":              true,
		"network_access_eks":                     true,
		"network_access_lambda":                  true,
		"network_access_rds":                     true,
		"no_router_update_permission":            true,
		"ram_share_active":                       true,
		"s3_delete_bucket_permission":            true,
		"s3_replication_configured":              true,
		"scp_governance_configured":              true,
		"shadow_infrastructure":                  true,
	}

	preconditions := make(map[string]bool)
	postconditions := make(map[string]bool)

	for _, ch := range chains {
		for _, cap := range ch.Preconditions {
			preconditions[cap] = true
		}
		for _, cap := range ch.Postconditions {
			postconditions[cap] = true
		}
	}

	var unsatisfied int
	for cap := range preconditions {
		if postconditions[cap] || environmental[cap] {
			continue
		}
		unsatisfied++
		t.Errorf("unsatisfied precondition %q: not produced by any chain and not classified as environmental", cap)
	}
	if unsatisfied > 0 {
		t.Errorf("total: %d unclassified unsatisfied preconditions", unsatisfied)
	}
}

// F7: Critical controls should be in chains or classified.
// 1,811 controls (51%) are orphans — too many to chain-enroll at once.
// The invariant guards the critical tier: every critical orphan must be
// classified as standalone-valid or chain-missing (gap-finder backlog).
func TestNoOrphanControls(t *testing.T) {
	controls, chains := loadCatalog(t)

	referenced := make(map[string]bool)
	for _, ch := range chains {
		for _, cid := range ch.ControlIDs {
			referenced[string(cid)] = true
		}
	}

	// Chain-missing: critical orphans where a chain should exist but doesn't.
	// These are gap-finder backlog items — the chain needs to be authored.
	chainMissing := map[string]bool{
		// Ghost controls not in any ghost-cascade chain
		"CTL.COGNITO.FEDERATION.GHOST.IDENTITY.001":        true,
		"CTL.COGNITO.GHOST.PRESIGNUP.001":                  true,
		"CTL.FIREHOSE.GHOST.ICEBERG.001":                   true,
		"CTL.IAM.SSO.IDENTITYSOURCE.GHOST.001":             true,
		"CTL.VERIFIEDPERMISSIONS.IDENTITYSOURCE.GHOST.001": true,
		// DocumentDB network controls not in existing DocDB chains
		"CTL.DOCUMENTDB.INSTANCE.PUBLIC.001": true,
		"CTL.DOCUMENTDB.SG.OPEN.001":         true,
		// DNS dangling not in existing R53 chains
		"CTL.DNS.DANGLING.002": true,
		"CTL.DNS.DANGLING.003": true,
		// Lambda MicroVM — new service, no chains authored yet
		"CTL.LAMBDA.MICROVM.EXECROLE.001":           true,
		"CTL.LAMBDA.MICROVM.INGRESSAUTH.001":        true,
		"CTL.LAMBDA.MICROVM.S3PUBLIC.001":           true,
		"CTL.LAMBDA.MICROVM.SHELLAUTH.ELEVATED.001": true,
		"CTL.LAMBDA.MICROVM.SNAPSHOTSECRET.001":     true,
		"CTL.LAMBDA.MICROVM.WILDCARD.ELEVATED.001":  true,
		// Bedrock AgentCore not in existing AgentCore chains
		"CTL.BEDROCK.AGENTCORE.CRED.001":               true,
		"CTL.BEDROCK.AGENTCORE.VERSION.VULNERABLE.001": true,
		// MCP governance — new capability, no chains
		"CTL.ORG.MCP.FAILOPEN.001": true,
		"CTL.ORG.MCP.NORULES.001":  true,
		// Cognito controls not in existing Cognito chains
		"CTL.COGNITO.IDPOOL.UNAUTH.DDB.001":        true,
		"CTL.COGNITO.CLIENT.WRITEATTR.DEFAULT.001": true,
	}

	var orphans int
	bySev := make(map[policy.Severity]int)
	var unclassified []string

	var standaloneCritical int
	for _, ctl := range controls {
		if referenced[string(ctl.ID)] {
			continue
		}
		orphans++
		bySev[ctl.Severity]++

		if ctl.Severity == policy.SeverityCritical && !chainMissing[string(ctl.ID)] {
			standaloneCritical++
		}
	}

	// Regression guard: fail if new critical orphans appear that aren't classified.
	// As chains are authored, critical orphan count should decrease.
	knownCriticalOrphans := 110
	actualCritical := bySev[policy.SeverityCritical]
	if actualCritical > knownCriticalOrphans {
		// Find the new ones
		for _, ctl := range controls {
			if referenced[string(ctl.ID)] || ctl.Severity != policy.SeverityCritical {
				continue
			}
			if !chainMissing[string(ctl.ID)] {
				// Check if it's one of the known standalone ones by seeing if
				// total count exceeds known — new controls need classification
				unclassified = append(unclassified, string(ctl.ID))
			}
		}
		// Only the excess are truly new
		excess := actualCritical - knownCriticalOrphans
		for i := 0; i < excess && i < len(unclassified); i++ {
			t.Errorf("new unclassified critical orphan: %s", unclassified[i])
		}
		t.Errorf("critical orphan count increased: %d (was %d) — classify new controls as standalone-valid or chain-missing",
			actualCritical, knownCriticalOrphans)
	}

	t.Logf("orphan controls: %d total (critical=%d [%d chain-missing, %d standalone], high=%d, medium=%d, low=%d, info=%d)",
		orphans, actualCritical, len(chainMissing), actualCritical-len(chainMissing),
		bySev[policy.SeverityHigh], bySev[policy.SeverityMedium],
		bySev[policy.SeverityLow], bySev[policy.SeverityInfo])
}

// Every control a chain names must exist in the catalog, or the chain can
// never fire. The other chain tests skip unknown IDs, so they miss this.
func TestChainMembersExist(t *testing.T) {
	controls, chains := loadCatalog(t)
	ids := make(map[string]bool, len(controls))
	for i := range controls {
		ids[string(controls[i].ID)] = true
	}
	for _, ch := range chains {
		for _, cid := range ch.ControlIDs {
			if !ids[string(cid)] {
				t.Errorf("chain %s names unknown control %s: fix the ID in internal/chains or add the control", ch.ID, cid)
			}
		}
	}
}

// An old ID leads to one chain, so it is in no other chain and isn't in use.
func TestFormerChainIDsAreUnique(t *testing.T) {
	_, chains := loadCatalog(t)
	seen := map[kernel.ChainID]bool{}
	for i := range chains {
		seen[chains[i].ID] = true
	}
	renamed := 0
	for i := range chains {
		for _, id := range chains[i].FormerIDs {
			renamed++
			if seen[id] {
				t.Errorf("%s: the former ID %s is in use", chains[i].ID, id)
			}
			seen[id] = true
		}
	}
	if renamed < 4 {
		t.Errorf("%d former IDs, want at least the 4 of the renamed chains", renamed)
	}
}
