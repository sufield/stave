package readiness

import (
	"fmt"
	"io"
	"strings"

	"github.com/sufield/stave/pkg/stave"
)

// writeText renders the readiness rows as plain, grep-friendly text:
// observed asset types, then one line per control and per chain. No
// totals or ranking; aggregate with --format json and a query tool.
func writeText(w io.Writer, r stave.ReadinessReport) error {
	var b strings.Builder
	b.WriteString("Stave Readiness\n===============\n\nObserved asset types:\n")
	for _, t := range r.ObservedAssetTypes {
		fmt.Fprintf(&b, "  %s\n", t)
	}
	b.WriteString("\nControls (status, control, applicable asset types):\n")
	for _, c := range r.Controls {
		types := make([]string, len(c.ApplicableAssetTypes))
		for i, t := range c.ApplicableAssetTypes {
			types[i] = string(t)
		}
		fmt.Fprintf(&b, "  %-14s %s  %s\n", c.Status, c.ControlID, strings.Join(types, ","))
	}
	b.WriteString("\nChains (status, chain, blocking members):\n")
	for _, c := range r.Chains {
		fmt.Fprintf(&b, "  %-14s %s", c.Status, c.ChainID)
		if len(c.BlockedBy) > 0 {
			fmt.Fprintf(&b, "  blocked_by=%s", joinIDs(c.BlockedBy))
		}
		if len(c.IndeterminateMembers) > 0 {
			fmt.Fprintf(&b, "  indeterminate=%s", joinIDs(c.IndeterminateMembers))
		}
		b.WriteString("\n")
	}
	b.WriteString("\nMissing fields (control, asset type, field no snapshot carries):\n")
	for _, m := range r.MissingFields {
		fmt.Fprintf(&b, "  %s  %s  %s\n", m.ControlID, m.AssetType, m.Field)
	}
	b.WriteString("\nNext: `stave apply --observations DIR` evaluates the controls that can fire; add the missing fields to your snapshot for the rest.\n")
	if _, err := io.WriteString(w, b.String()); err != nil {
		return fmt.Errorf("write readiness: %w", err)
	}
	return nil
}

func joinIDs(ids []stave.ControlID) string {
	s := make([]string, len(ids))
	for i, id := range ids {
		s[i] = string(id)
	}
	return strings.Join(s, ",")
}
