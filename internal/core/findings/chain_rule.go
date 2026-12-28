package findings

import (
	"slices"

	policy "github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/internal/core/kernel"
)

// ChainRule is what made a chain fire: a saved result keeps it, so that a
// later comparison can tell a fixed chain from one whose rule changed.
type ChainRule struct {
	ChainID kernel.ChainID `json:"chain"`
	// FormerIDs are the IDs that the chain had in older versions.
	FormerIDs           []kernel.ChainID   `json:"former_ids,omitempty"`
	Controls            []kernel.ControlID `json:"controls"`
	RequiredControls    []kernel.ControlID `json:"required_controls,omitempty"`
	EscalationThreshold int                `json:"escalation_threshold"`
	// Scope, ScopeField and LinkedByID say how the chain joins resources.
	Scope      policy.ChainScope  `json:"scope,omitempty"`
	ScopeField string             `json:"scope_field,omitempty"`
	LinkedByID []kernel.ControlID `json:"linked_by_id,omitempty"`
}

// NewChainRule returns the rule of a chain definition.
func NewChainRule(c *policy.ChainDefinition) ChainRule {
	return ChainRule{
		ChainID: c.ID, FormerIDs: c.FormerIDs, Controls: c.ControlIDs, RequiredControls: c.RequiredControls,
		EscalationThreshold: c.EscalationThreshold, Scope: c.Scope, ScopeField: c.ScopeField, LinkedByID: c.LinkedByID,
	}
}

// Same reports whether both rules fire for the same resources, whatever the
// ID of the chain.
func (r *ChainRule) Same(o *ChainRule) bool {
	scope := func(s policy.ChainScope) policy.ChainScope {
		if s == policy.ScopeAsset {
			return ""
		}
		return s
	}
	same := func(a, b []kernel.ControlID) bool {
		return slices.Equal(slices.Sorted(slices.Values(a)), slices.Sorted(slices.Values(b)))
	}
	return r.EscalationThreshold == o.EscalationThreshold && scope(r.Scope) == scope(o.Scope) && r.ScopeField == o.ScopeField &&
		same(r.Controls, o.Controls) && same(r.RequiredControls, o.RequiredControls) && same(r.LinkedByID, o.LinkedByID)
}

// FindChainRule returns the rule of the chain that has this ID, or had it in
// an older version, or nil.
func FindChainRule(rules []ChainRule, id kernel.ChainID) *ChainRule {
	for i := range rules {
		if rules[i].ChainID == id || slices.Contains(rules[i].FormerIDs, id) {
			return &rules[i]
		}
	}
	return nil
}
