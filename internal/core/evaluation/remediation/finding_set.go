package remediation

import (
	"slices"

	policy "github.com/sufield/stave/internal/core/controldef"
)

// FindingSet wraps a slice of Findings for aggregate operations.
// Replaces near-identical multi-probe accumulation loops in
// cmd/trend with a single named pass — callers ask the set for the
// summary they want instead of reproducing the
// "iterate, branch on a predicate, mutate counters" boilerplate at
// every site.
//
// FindingSet is a thin slice alias; conversion is a no-op
// (FindingSet(slice)) and the underlying capacity / mutation
// semantics match the wrapped slice. The methods dispatch through
// the embedded evaluation.Finding's predicates (IsCritical,
// SeverityLabel), so adding a new aggregate touches one
// type instead of every call site.
type FindingSet []Finding

// ViolatedRequirements returns a sorted list of unique requirement IDs that the
// set's findings violate for the given compliance framework. A
// finding contributes its ControlCompliance entry; controls that
// declare no citation for the framework are skipped.
//
// Centralised so cmd/trend's per-framework readiness pass stops
// walking ControlCompliance.Get inline.
func (s FindingSet) ViolatedRequirements(framework policy.ComplianceFramework) []string {
	if len(s) == 0 {
		return nil
	}
	seen := map[string]struct{}{}
	for i := range s {
		req := s[i].ControlCompliance.Get(framework)
		if req.IsEmpty() {
			continue
		}
		seen[string(req)] = struct{}{}
	}
	if len(seen) == 0 {
		return nil
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}
