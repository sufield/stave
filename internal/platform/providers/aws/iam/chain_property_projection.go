package iam

import (
	"slices"

	"github.com/sufield/stave/internal/core/asset"
)

// ProjectChainProperties walks every CloudIdentity in the
// snapshot, runs the role-chain resolver against it, and writes
// the resulting confused-deputy and TOCTOU annotations back into
// each identity's Properties under the project's
// `identity.escalation.*` and `identity.chain.*` conventions.
//
// Why mutate the snapshot in-place: the predicate engine
// evaluates `ctrl.v1` controls against `Snapshot.Identities[i].
// Properties` directly. Without this projector, the controls that
// consume Iter 5/6 chain output (CTL.IAM.ESCALATE.CONFUSED.*,
// CTL.IAM.CHAIN.GHOST.DELETION.001) would require an upstream
// collector to compute the booleans — every Stave deployment
// would need a custom extraction step. By projecting inside Stave
// the controls work out-of-the-box on any snapshot whose IAM
// identities carry the standard policy / trust JSON.
//
// A value that the collector wrote is never replaced, and nothing is written for
// data that is missing: the controls are then undecided.
//
// Callers should invoke this function exactly once per
// (PerformAssessment, snapshot-set), AFTER the observation loader
// returns the snapshots and BEFORE the predicate engine runs.
// The projection is idempotent — running it twice on the same
// snapshot is a no-op the second time around.
func ProjectChainProperties(snap *asset.Snapshot) {
	if snap == nil || (len(snap.Identities) == 0 && len(snap.Assets) == 0) {
		return
	}
	resolved, trusts := ResolveAllPrincipals(snap)
	chainsByPrincipal := resolveChainsByResolved(snap, resolved, trusts)
	for i := range snap.Identities {
		id := &snap.Identities[i]
		chains := chainsByPrincipal[string(id.ID)]
		if id.Properties == nil {
			id.Properties = make(map[string]any)
		}
		writeChainProjections(id.Properties, chains)
		writeReconProjections(id.Properties, resolved[string(id.ID)])
	}
	for i := range snap.Assets {
		a := &snap.Assets[i]
		if !a.IsIdentityAsset() {
			continue
		}
		writeReconProjections(a.Properties, resolved[string(a.ID)])
	}
}

// ChainPropertyEnricher adapts ProjectChainProperties to the
// app-layer SnapshotEnricher port (defined in
// internal/app/contracts). The composition root constructs one
// of these and threads it through AuditWorkflow.SnapshotEnricher
// — the eval package never imports this package directly, so the
// hexagonal app→platform boundary stays intact.
type ChainPropertyEnricher struct{}

// NewChainPropertyEnricher returns a SnapshotEnricher
// implementation backed by ProjectChainProperties. Stateless;
// safe to construct on every call.
func NewChainPropertyEnricher() *ChainPropertyEnricher {
	return &ChainPropertyEnricher{}
}

// EnrichSnapshot satisfies the appcontracts.SnapshotEnricher
// interface. Delegates to the package-level projector so the
// implementation stays in one place.
func (*ChainPropertyEnricher) EnrichSnapshot(snap *asset.Snapshot) {
	ProjectChainProperties(snap)
}

func resolveChainsByResolved(
	snap *asset.Snapshot,
	resolved map[string]*ResolvedPermissions,
	trusts map[string]*PolicyDocument,
) map[string][]RoleChain {
	if len(resolved) == 0 {
		return nil
	}
	serviceTrusts := ExtractServiceTrusts(snap)
	awsPrincipalTrusts := ExtractAWSTrustedPrincipals(snap)
	scheduledDeletions := ExtractScheduledDeletions(snap)
	resourceRoleBindings := ExtractResourceRoleBindings(snap)

	out := make(map[string][]RoleChain, len(snap.Identities))
	for i := range snap.Identities {
		id := &snap.Identities[i]
		chains := ResolveChains(RoleChainInput{
			PrincipalARN:         string(id.ID),
			ResolvedIndex:        resolved,
			TrustPolicies:        trusts,
			ServiceTrusts:        serviceTrusts,
			AWSPrincipalTrusts:   awsPrincipalTrusts,
			ScheduledDeletions:   scheduledDeletions,
			ResourceRoleBindings: resourceRoleBindings,
			AccountID:            ExtractAccountIDFromARN(string(id.ID)),
		})
		if len(chains) > 0 {
			out[string(id.ID)] = chains
		}
	}
	return out
}

// writeChainProjections folds one principal's chain results into
// the property booleans that the IAM escalation / chain controls
// read at predicate-evaluation time. Diagnostic fields
// (target_role, scheduled_deletion_at, ...) are populated alongside
// the .present booleans so the controls' observation_fields render
// meaningful evidence.
//
// Only chains that were found are written. Finding none doesn't prove that
// there is none: a role, a resource or an SCP may not have been collected.
func writeChainProjections(props map[string]any, chains []RoleChain) {
	confusedLambda := chainProjection{}
	confusedCfn := chainProjection{}
	ghostDeletion := chainProjection{}

	for ci := range chains {
		ch := &chains[ci]
		for hi := range ch.Hops {
			hop := &ch.Hops[hi]
			switch hop.Type {
			case HopTypeLambdaInvokeExisting:
				confusedLambda.note(hop, ch)
			case HopTypeCfnUpdateExisting:
				confusedCfn.note(hop, ch)
			}
		}
		if !ch.ScheduledDeletionAt.IsZero() {
			ghostDeletion.noteGhost(ch)
		}
	}

	for _, found := range []struct {
		present bool
		path    []string
		value   map[string]any
	}{
		{confusedLambda.present, []string{"identity", "escalation", "confused_lambda_invoke"}, confusedLambda.toMap("function_arn")},
		{confusedCfn.present, []string{"identity", "escalation", "confused_cfn_update"}, confusedCfn.toMap("stack_arn")},
		{ghostDeletion.present, []string{"identity", "chain", "ghost_deletion"}, ghostDeletion.toGhostMap()},
	} {
		if _, written := walkProperty(props, found.path); found.present && !written {
			mutateNested(props, found.path, found.value)
		}
	}
}

// chainProjection accumulates the diagnostic fields for a single
// projected chain primitive. Kept tiny so the writeChainProjections
// orchestration stays linear.
type chainProjection struct {
	present     bool
	resourceARN string
	targetRole  string
	hopCount    int

	// ghostDeletionAt holds the earliest scheduled deletion
	// timestamp (RFC3339 string) across the chains that
	// contributed to this projection. Zero when no chain was
	// ghost-tagged.
	ghostDeletionAt string
}

func (p *chainProjection) note(hop *RoleHop, chain *RoleChain) {
	p.present = true
	if p.resourceARN == "" {
		// Trigger ARN sits on the inbound side of the hop —
		// FromARN is the principal, ToARN is the role. The
		// resource that mediated the hop (function / stack ARN)
		// is captured in the chain by virtue of having produced
		// the hop type; for the projection we surface the
		// target role and the chain depth, leaving the literal
		// resource ARN to be filled by callers that need it
		// (Iter 6's walker emits one chain per hop, so a
		// future enhancement can stash the resource ARN on the
		// hop itself).
		p.resourceARN = ""
	}
	if p.targetRole == "" {
		p.targetRole = hop.ToARN
	}
	p.hopCount = max(p.hopCount, len(chain.Hops))
}

func (p *chainProjection) noteGhost(chain *RoleChain) {
	p.present = true
	if p.targetRole == "" {
		p.targetRole = chain.FinalRoleARN
	}
	p.hopCount = max(p.hopCount, len(chain.Hops))
	ts := chain.ScheduledDeletionAt.UTC().Format("2006-01-02T15:04:05Z07:00")
	if p.ghostDeletionAt == "" || ts < p.ghostDeletionAt {
		p.ghostDeletionAt = ts
	}
}

func (p *chainProjection) toMap(resourceField string) map[string]any {
	out := map[string]any{"present": p.present}
	if p.targetRole != "" {
		out["target_role"] = p.targetRole
	}
	if p.resourceARN != "" {
		out[resourceField] = p.resourceARN
	}
	if p.hopCount > 0 {
		out["hop_count"] = p.hopCount
	}
	return out
}

func (p *chainProjection) toGhostMap() map[string]any {
	out := map[string]any{"present": p.present}
	if p.targetRole != "" {
		out["target_role"] = p.targetRole
	}
	if p.hopCount > 0 {
		out["hop_count"] = p.hopCount
	}
	if p.ghostDeletionAt != "" {
		out["scheduled_deletion_at"] = p.ghostDeletionAt
	}
	return out
}

// mutateNested writes value at the supplied key path inside props,
// creating intermediate map[string]any nodes when missing. Coerces
// existing non-map values along the path to maps — this is the
// "fail loud, never fake" choice: a stale collector field at the
// same path would otherwise silently shadow the projection.
func mutateNested(props map[string]any, path []string, value map[string]any) {
	if len(path) == 0 {
		return
	}
	cur := props
	for i, key := range path {
		if i == len(path)-1 {
			cur[key] = value
			return
		}
		next, ok := cur[key].(map[string]any)
		if !ok {
			next = make(map[string]any)
			cur[key] = next
		}
		cur = next
	}
}

// writeReconProjections writes what the principal can find out about other
// principals. Without the policies, or with a layer that can't be read, it
// writes nothing. Without an SCP it reports what the policies allow, like the
// other IAM controls: an SCP could only take permissions away.
func writeReconProjections(props map[string]any, perms *ResolvedPermissions) {
	if perms == nil || !perms.PoliciesCollected || perms.layersUnreadable {
		return
	}
	recon := map[string]any{}
	if v, ok := walkProperty(props, []string{"identity", "reconnaissance"}); ok {
		if collected, isMap := v.(map[string]any); isMap {
			recon = collected
		}
	}
	can := func(field string, actions ...string) bool {
		if _, written := recon[field]; !written {
			recon[field] = !slices.ContainsFunc(actions, func(a string) bool { return !perms.layers.allowsAction(a) })
		}
		allowed, _ := recon[field].(bool)
		return allowed
	}
	canEnum := can("can_enumerate_principals", "iam:ListUsers", "iam:ListRoles")
	canRead := can("can_read_principal_policies", "iam:GetUserPolicy", "iam:GetPolicyVersion", "iam:ListAttachedUserPolicies")
	canSim := can("can_simulate_policies", "iam:SimulatePrincipalPolicy")
	can("can_read_credentials", "iam:GetLoginProfile", "iam:ListAccessKeys")

	if _, written := recon["victim_selection_capability"]; !written {
		capability := "none"
		switch {
		case canEnum && canRead && canSim:
			capability = "full"
		case canEnum && canRead:
			capability = "partial"
		case perms.layers.allowsEscalation():
			capability = "blind"
		}
		recon["victim_selection_capability"] = capability
	}
	mutateNested(props, []string{"identity", "reconnaissance"}, recon)
}
