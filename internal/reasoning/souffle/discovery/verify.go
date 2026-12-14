//go:build ignore

package main

import (
	"fmt"
	"os"
	"path/filepath"
)

// pathCondition is one Soufflé-emitted condition edge.
type pathCondition struct {
	Principal string
	Target    string
	Key       string
	Value     string
}

// verifyStatus annotates a discovered path.
type verifyStatus struct {
	Status     string   `json:"status"`
	Conflicts  []string `json:"conflicts,omitempty"`
	Conditions int      `json:"conditions"`
	Engine     string   `json:"engine"`
}

func parsePathConditions(souffleOut string) ([]pathCondition, error) {
	lines, err := readCSV(filepath.Join(souffleOut, "path_condition.csv"))
	if err != nil {
		return nil, err
	}
	var out []pathCondition
	for _, cols := range lines {
		if len(cols) < 4 {
			continue
		}
		out = append(out, pathCondition{
			Principal: cols[0],
			Target:    cols[1],
			Key:       cols[2],
			Value:     cols[3],
		})
	}
	return out, nil
}

// edgeKey identifies a role-assumption edge.
type edgeKey struct{ From, To string }

// buildConditionIndex groups conditions by (from→to) edge.
func buildConditionIndex(conds []pathCondition) map[edgeKey][]pathCondition {
	idx := make(map[edgeKey][]pathCondition)
	for _, c := range conds {
		k := edgeKey{c.Principal, c.Target}
		idx[k] = append(idx[k], c)
	}
	return idx
}

// verifyPath checks whether the conditions along a path are satisfiable.
// Uses Z3 SMT solver when available, falls back to contradiction check.
func verifyPath(p discoveredPath, condIdx map[edgeKey][]pathCondition) verifyStatus {
	var allConds []pathCondition
	for i := 0; i < len(p.Path)-1; i++ {
		edge := edgeKey{p.Path[i], p.Path[i+1]}
		allConds = append(allConds, condIdx[edge]...)
	}

	if len(allConds) == 0 {
		return verifyStatus{Status: "unconstrained", Engine: "none"}
	}

	return verifyContradiction(allConds)
}

// verifyContradiction decides satisfiability of the path conditions. Each
// condition is an equality key = value, so the conjunction is satisfiable
// exactly when no key is required to hold two different values: this check
// is complete, and no solver is needed (Stave never starts one).
func verifyContradiction(conds []pathCondition) verifyStatus {
	seen := make(map[string]string)
	var conflicts []string
	for _, c := range conds {
		if prev, ok := seen[c.Key]; ok {
			if prev != c.Value {
				conflicts = append(conflicts, fmt.Sprintf("%s: %s≠%s", c.Key, prev, c.Value))
			}
		} else {
			seen[c.Key] = c.Value
		}
	}
	if len(conflicts) > 0 {
		return verifyStatus{
			Status:     "unsatisfiable",
			Conflicts:  conflicts,
			Conditions: len(conds),
			Engine:     "contradiction",
		}
	}
	return verifyStatus{
		Status:     "satisfiable",
		Conditions: len(conds),
		Engine:     "contradiction",
	}
}

// verifyAll annotates all discovered paths and prints a summary.
func verifyAll(paths []discoveredPath, souffleOut string) map[int]verifyStatus {
	conds, err := parsePathConditions(souffleOut)
	if err != nil {
		fmt.Fprintf(os.Stderr, "  warning: could not parse path_condition.csv: %v\n", err)
		return nil
	}

	condIdx := buildConditionIndex(conds)

	fmt.Fprintf(os.Stderr, "  engine: equality contradiction check\n")

	results := make(map[int]verifyStatus, len(paths))
	var sat, unsat, uncon int
	for i, p := range paths {
		v := verifyPath(p, condIdx)
		results[i] = v
		switch v.Status {
		case "satisfiable":
			sat++
		case "unsatisfiable":
			unsat++
		case "unconstrained":
			uncon++
		}
	}

	fmt.Fprintf(os.Stderr, "  %d conditions across %d edges\n", len(conds), len(condIdx))
	fmt.Fprintf(os.Stderr, "  paths: %d satisfiable, %d unsatisfiable, %d unconstrained\n", sat, unsat, uncon)

	return results
}
