package main

import (
	"errors"
	"fmt"
	"io"
	"slices"
)

// The findings that Stave saved in a run file of the IAM app.
func readFindings(path string) ([]key, error) {
	db, err := openReadOnly(path)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	if err := checkTable(db, "findings", "principal", "control"); err != nil {
		return nil, fmt.Errorf("%s: %w: compare needs a file from the IAM app, with Stave's findings", path, err)
	}
	rows, err := textRows(db, `SELECT principal, control FROM findings ORDER BY principal, control`, 2)
	if err != nil {
		return nil, err
	}
	var out []key
	for _, r := range rows {
		out = append(out, key{r[0], r[1]})
	}
	return out, nil
}

var errDiffers = errors.New("the engines and Stave disagree")

// compare prints every difference between the possible pass and Stave.
func compare(snap *Snapshot, d *decision, stave []key, stdout io.Writer) error {
	verdicts, err := d.verdicts(snap)
	if err != nil {
		return err
	}
	agree, differ, undecided, notEncoded := 0, 0, 0, 0
	for _, v := range verdicts {
		k := key{v.Principal, v.Control}
		inStave := slices.Contains(stave, k)
		found := v.Verdict == "SAT" || v.Verdict == "SAT_IF"
		switch {
		case v.Verdict == "UNDECIDED":
			undecided++
			fmt.Fprintf(stdout, "UNDECIDED    %s %s: a solver gave up; Stave found it: %v\n", k.principal, k.control, inStave)
		case found && inStave:
			agree++
		case found:
			differ++
			fmt.Fprintf(stdout, "ONLY ENGINES %s %s: %s, witness %s\n", k.principal, k.control, v.Verdict, v.Witness)
		case inStave:
			differ++
			fmt.Fprintf(stdout, "ONLY STAVE   %s %s: %s, %s\n", k.principal, k.control, v.Verdict, snap.whyNot(k, v))
		}
	}
	for _, k := range stave {
		switch {
		case !slices.ContainsFunc(questions, func(q Question) bool { return q.Control == k.control }):
			notEncoded++
			fmt.Fprintf(stdout, "NOT_ENCODED  %s %s\n", k.principal, k.control)
		case snap.principal(k.principal).ARN == "":
			differ++
			fmt.Fprintf(stdout, "ONLY STAVE   %s %s: no such user or role in the snapshot\n", k.principal, k.control)
		}
	}
	fmt.Fprintf(stdout, "%d agree, %d disagreements, %d undecided, %d not encoded\n", agree, differ, undecided, notEncoded)
	if differ > 0 {
		return errDiffers
	}
	return nil
}

// whyNot names the first action that is not allowed, on the target where most
// of the actions before it are.
func (s *Snapshot) whyNot(k key, v Verdict) string {
	if v.Verdict == "ALREADY_ADMIN" {
		return "which has no other verdict"
	}
	p := s.principal(k.principal)
	why, allowed := "nothing to use it on", -1
	for _, q := range questions {
		if q.Control != k.control {
			continue
		}
		targets := s.targetsOrRoles(p, q)
		for _, t := range targets {
			e := s.evidence(p, q, t, false)
			if n := slices.Index(q.Actions, e.missing); n > allowed {
				allowed, why = n, fmt.Sprintf("%s is not allowed on %s", e.missing, t)
				if !onTarget(e.missing) && q.Target != "assume_role" {
					why = fmt.Sprintf("%s is not allowed on %s", e.missing, s.probe(e.missing))
				}
			}
		}
	}
	return why
}

func (s *Snapshot) targetsOrRoles(p Principal, q Question) []string {
	if q.Target != "assume_role" {
		return s.targets(p, q, false)
	}
	var out []string
	for _, r := range s.Principals {
		if r.Kind == "role" && r.ARN != p.ARN {
			out = append(out, r.ARN)
		}
	}
	return out
}
