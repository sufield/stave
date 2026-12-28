package remediation

import (
	"maps"
	"slices"

	"github.com/sufield/stave/internal/core/evaluation"
)

// BaselineEntriesFromFindings converts findings to deduplicated, sorted baseline entries.
func BaselineEntriesFromFindings(findings []Finding) []evaluation.BaselineEntry {
	if len(findings) == 0 {
		return nil
	}

	unique := make(map[evaluation.BaselineEntryKey]evaluation.BaselineEntry, len(findings))
	for i := range findings {
		f := &findings[i]
		entry := evaluation.BaselineEntryFromFinding(&f.Finding)
		unique[entry.Key()] = entry
	}

	entries := slices.Collect(maps.Values(unique))
	evaluation.SortBaselineEntries(entries)
	return entries
}
