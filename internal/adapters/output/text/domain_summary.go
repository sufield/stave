package text

import (
	"cmp"
	"slices"

	"github.com/sufield/stave/internal/core/evaluation"
	"github.com/sufield/stave/internal/core/kernel"
	"github.com/sufield/stave/internal/util/strutil"
)

// DomainCount is the number of violations and of undecided checks in one asset
// domain.
type DomainCount struct {
	Domain     kernel.AssetDomain
	Violations int
	Undecided  int
}

// CountByDomain counts the report's findings by asset domain, sorted by domain.
// It doesn't read the checks: a missing field can leave a check's verdict at
// violation, and only the finding says that the check is undecided.
func CountByDomain(result *evaluation.ComplianceReport) []DomainCount {
	counts := map[kernel.AssetDomain]*DomainCount{}
	for _, list := range [][]evaluation.Finding{result.Findings, result.IndeterminateFindings} {
		for i := range list {
			d := kernel.AssetDomain(cmp.Or(strutil.ToLowerTrim(string(list[i].AssetType.Domain())), "unknown"))
			if counts[d] == nil {
				counts[d] = &DomainCount{Domain: d}
			}
			if list[i].IsIndeterminate() {
				counts[d].Undecided++
			} else {
				counts[d].Violations++
			}
		}
	}

	res := make([]DomainCount, 0, len(counts))
	for _, c := range counts {
		res = append(res, *c)
	}
	slices.SortFunc(res, func(a, b DomainCount) int {
		return cmp.Compare(a.Domain, b.Domain)
	})
	return res
}
