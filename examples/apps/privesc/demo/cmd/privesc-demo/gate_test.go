package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sufield/stave/examples/apps/privesc/demo/steampipe"
	"github.com/sufield/transform/iam"
)

// minPaths is the gate: how many of the 31 paths (the 30, plus privesc2) must fire, each
// on its own lab's snapshot. Raise it as each iteration lands.
const minPaths = 31

// TestPathsGate evaluates each lab's isolated snapshot (testdata/labs, written
// by labs.sh) and counts the labs whose expected control fires on the
// expected principal. Gate on presence, not on exact totals: some
// principals fire extra controls.
func TestPathsGate(t *testing.T) {
	var expected []struct{ Lab, Principal, Control string }
	b, err := os.ReadFile("../../testdata/expected.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &expected); err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, e := range expected {
		code, out, stderr := runMain(t, "evaluate", "../../testdata/labs/"+e.Lab+".db")
		if code != 0 {
			t.Fatalf("%s: exit %d: %s", e.Lab, code, stderr)
		}
		if strings.Contains(out, "/"+e.Principal+" "+e.Control+"\n") {
			n++
		} else {
			t.Logf("silent: %s (%s on %s)", e.Lab, e.Control, e.Principal)
		}
	}
	t.Logf("%d of %d paths fire", n, len(expected))
	if n < minPaths {
		t.Fatalf("%d of %d paths fire, gate is %d", n, len(expected), minPaths)
	}
}

// snapshotOf transforms a saved lab snapshot.
func snapshotOf(t *testing.T, lab string) (*iam.Snapshot, []string) {
	t.Helper()
	db, err := sql.Open("sqlite3", "file:../../testdata/labs/"+lab+".db?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	s, err := iam.Transform(context.Background(), db, iam.Options{})
	if err != nil {
		t.Fatal(err)
	}
	var arns []string
	rows, err := db.Query(`SELECT arn FROM iam_user UNION ALL SELECT arn FROM iam_role`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var a string
		rows.Scan(&a)
		arns = append(arns, a)
	}
	return s, arns
}

// The :root-only role (trap captured by labs.sh --traps) stays silent: no
// principal without an identity grant for sts:AssumeRole may reach it. The
// emulator's own user has full access, so it legitimately can.
func TestRootOnlyTrustStaysSilent(t *testing.T) {
	s, principals := snapshotOf(t, "permissive-role-trust")
	role := "arn:aws:iam::000000000000:role/privesc-permissive-role-trust"
	for _, p := range principals {
		for _, g := range s.Evidence(p, "assume_role") {
			for _, target := range g.Targets {
				if target == role && p != steampipe.EmulatorCaller {
					t.Errorf("%s reaches %s via %s %s", p, role, g.Policy, g.Statement)
				}
			}
		}
	}
}

// TestTraps judges the trap labs captured by labs.sh --traps: fp traps and
// the boundary cases that must stay silent on their principals (no
// escalation finding at all), fn traps and boundary cases that must fire
// their control. Gate: 0 of 5 fp traps fire, 4 of 4 fn traps fire, 4 of 4
// boundary fixtures come out as AWS decides.
func TestTraps(t *testing.T) {
	var traps []struct {
		Lab, Kind string
		Silent    []string                              // no escalation finding at all
		Fires     []struct{ Principal, Control string } // must fire
		Quiet     []struct{ Principal, Control string } // must not fire this control
	}
	b, err := os.ReadFile("../../testdata/traps.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &traps); err != nil {
		t.Fatal(err)
	}
	right := map[string]int{}
	total := map[string]int{}
	for _, tr := range traps {
		if len(tr.Silent) == 0 && len(tr.Fires) == 0 && len(tr.Quiet) == 0 {
			continue // judged by its own test
		}
		code, out, stderr := runMain(t, "evaluate", "../../testdata/labs/"+tr.Lab+".db")
		if code != 0 {
			t.Fatalf("%s: exit %d: %s", tr.Lab, code, stderr)
		}
		ok := true
		for _, p := range tr.Silent {
			for _, line := range strings.Split(out, "\n") {
				if strings.Contains(line, "/"+p+" CTL.") {
					t.Errorf("%s: %s must be silent: %s", tr.Lab, p, line)
					ok = false
				}
			}
		}
		for _, q := range tr.Quiet {
			if strings.Contains(out, "/"+q.Principal+" "+q.Control+"\n") {
				t.Errorf("%s: %s must not fire %s", tr.Lab, q.Principal, q.Control)
				ok = false
			}
		}
		for _, f := range tr.Fires {
			if !strings.Contains(out, "/"+f.Principal+" "+f.Control+"\n") {
				t.Errorf("%s: %s should fire %s", tr.Lab, f.Principal, f.Control)
				ok = false
			}
		}
		total[tr.Kind]++
		if ok {
			right[tr.Kind]++
		}
	}
	t.Logf("fp traps silent %d of %d, fn traps detected %d of %d, boundary fixtures right %d of %d, lateral fixtures right %d of %d, version traps right %d of %d",
		right["fp"], total["fp"], right["fn"], total["fn"], right["boundary"], total["boundary"], right["lateral"], total["lateral"], right["versions"], total["versions"])
	if total["fp"] != 5 || total["fn"] != 4 || total["boundary"] != 4 || total["lateral"] != 3 || total["versions"] != 2 {
		t.Errorf("trap set changed: %v", total)
	}
}

// TestMatchesBaseline: every lab the old CLI pipeline passed (iteration 0,
// testdata/baseline.txt) also passes here, lab for lab.
func TestMatchesBaseline(t *testing.T) {
	b, err := os.ReadFile("../../testdata/baseline.txt")
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) != 4 || f[0] != "PASS" {
			continue
		}
		n++
		code, out, stderr := runMain(t, "evaluate", "../../testdata/labs/"+f[1]+".db")
		if code != 0 || !strings.Contains(out, "/"+f[2]+" "+f[3]+"\n") {
			t.Errorf("%s: baseline passed, privesc-demo does not (exit %d) %s", f[1], code, stderr)
		}
	}
	if n != 29 {
		t.Errorf("baseline lists %d passing labs, want 29", n)
	}
}

// TestEveryFindingNamesPolicy: every open field, in every lab, is backed by
// grants that name a policy and a statement.
func TestEveryFindingNamesPolicy(t *testing.T) {
	dbs, _ := filepath.Glob("../../testdata/labs/*.db")
	fields := 0
	for _, path := range dbs {
		lab := strings.TrimSuffix(filepath.Base(path), ".db")
		s, arns := snapshotOf(t, lab)
		for _, arn := range arns {
			for _, f := range s.Fields(arn) {
				fields++
				g := s.Evidence(arn, f)
				if len(g) == 0 {
					t.Errorf("%s %s %s: no evidence", lab, arn, f)
				}
				for _, x := range g {
					if x.Policy == "" || x.Statement == "" {
						t.Errorf("%s %s %s: grant without policy or statement: %+v", lab, arn, f, x)
					}
				}
			}
		}
	}
	t.Logf("%d open fields, all with policy and statement", fields)
}
