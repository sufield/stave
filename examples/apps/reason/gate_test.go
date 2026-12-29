package main

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
)

const testdata = "../privesc/demo/testdata/"

// Never change a count to make the gate pass. A different count is a result.
const (
	wantCaptures = 50
	wantStave    = 110 // lines in stave_findings.txt
	wantFindings = 110
	wantLabs     = 59 // of those, on the labs in expected.json
	wantKnown    = 31
)

// report is the last line of the gate. Each test fills in its part.
var report struct{ known, labs, captures, mutants, broken int }

func TestMain(m *testing.M) {
	if err := checkEngines(); err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
	code := m.Run()
	fmt.Printf("known %d/%d, labs %d, captures %d, mutants %d, broken %d/%d\n",
		report.known, wantKnown, report.labs, report.captures, report.mutants, report.broken, len(brokenRules))
	os.Exit(code)
}

type answer struct{ Lab, Principal, Control string }

type trap struct {
	Lab          string
	Silent       []string
	Quiet, Fires []struct{ Principal, Control string }
}

func readJSON(t *testing.T, name string, to any) {
	t.Helper()
	data, err := os.ReadFile(testdata + name)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, to); err != nil {
		t.Fatal(err)
	}
}

func lines(found map[string][]string) []string {
	var all []string
	for lab, findings := range found {
		for _, f := range findings {
			all = append(all, lab+" "+f)
		}
	}
	slices.Sort(all)
	return all
}

// decideAll runs the engines on every file at once and returns the findings of
// each as "<principal ARN> <control>", and the principals with a path to an
// admin. decide fails if the engines disagree.
func decideAll(t *testing.T, files []string) (possible, certain map[string][]string, paths map[string]map[string][]Hop) {
	t.Helper()
	possible, certain, paths = map[string][]string{}, map[string][]string{}, map[string]map[string][]Hop{}
	var mu sync.Mutex
	t.Run("engines", func(t *testing.T) {
		for _, file := range files {
			lab := strings.TrimSuffix(filepath.Base(file), ".db")
			t.Run(lab, func(t *testing.T) {
				t.Parallel()
				snap, err := readSnapshot(file)
				if err != nil {
					t.Fatal(err)
				}
				d, err := decide(snap)
				if err != nil {
					t.Fatal(err)
				}
				for _, p := range []*pass{d.possible, d.certain} {
					for _, u := range p.undecided {
						t.Errorf("UNDECIDED %s", u)
					}
				}
				if _, err := d.verdicts(snap); err != nil { // the statements must explain every finding
					t.Error(err)
				}
				mu.Lock()
				defer mu.Unlock()
				possible[lab], certain[lab], paths[lab] = d.possible.findings, d.certain.findings, d.certain.paths
			})
		}
	})
	return possible, certain, paths
}

func TestGate(t *testing.T) {
	var known []answer
	var traps []trap
	readJSON(t, "expected.json", &known)
	readJSON(t, "traps.json", &traps)
	files, _ := filepath.Glob(testdata + "labs/*.db")
	if len(files) != wantCaptures {
		t.Fatalf("captures: %d, want %d", len(files), wantCaptures)
	}
	encoded := map[string]bool{}
	for _, q := range questions {
		encoded[q.Control] = true
	}

	data, err := os.ReadFile("testdata/stave_findings.txt")
	if err != nil {
		t.Fatal(err)
	}
	stave := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(stave) != wantStave {
		t.Fatalf("stave_findings.txt: %d lines, want %d", len(stave), wantStave)
	}
	stave = slices.DeleteFunc(stave, func(l string) bool { return !encoded[strings.Fields(l)[2]] })
	slices.Sort(stave)

	possible, certain, paths := decideAll(t, files)
	if t.Failed() {
		return
	}
	got := lines(possible)
	for _, l := range got {
		if !slices.Contains(stave, l) {
			t.Errorf("only the engines: %s", l)
		}
	}
	for _, l := range stave {
		if !slices.Contains(got, l) {
			t.Errorf("only Stave: %s", l)
		}
	}
	if sure := lines(certain); !slices.Equal(got, sure) {
		t.Errorf("SAT_IF findings: possible %v, certain %v", got, sure)
	}

	found := func(lab, name, control string) bool {
		return slices.ContainsFunc(possible[lab], func(f string) bool {
			arn, c, _ := strings.Cut(f, " ")
			return strings.HasSuffix(arn, "/"+name) && (control == "" || c == control)
		})
	}
	knownFound, labs := 0, map[string]bool{}
	var toAdmin []string
	for _, k := range known {
		labs[k.Lab] = true
		if !encoded[k.Control] {
			continue
		}
		if found(k.Lab, k.Principal, k.Control) {
			knownFound++
		} else {
			t.Errorf("known answer missing: %v", k)
		}
		for arn, path := range paths[k.Lab] {
			if strings.HasSuffix(arn, "/"+k.Principal) {
				toAdmin = append(toAdmin, k.Lab)
				for _, hop := range path {
					if hop.Control != k.Control {
						t.Errorf("%s: a hop uses %s, want %s", k.Lab, hop.Control, k.Control)
					}
				}
			}
		}
	}
	slices.Sort(toAdmin)
	if want := []string{"AssumeRole", "privesc4", "privesc5", "privesc6"}; !slices.Equal(toAdmin, want) {
		t.Errorf("path_to_admin for %v, want %v", toAdmin, want)
	}
	for _, tr := range traps {
		if _, ok := possible[tr.Lab]; !ok {
			t.Errorf("trap %s has no capture", tr.Lab)
		}
		for _, name := range tr.Silent {
			if found(tr.Lab, name, "") {
				t.Errorf("%s: %s must be silent", tr.Lab, name)
			}
		}
		for _, q := range tr.Quiet {
			if found(tr.Lab, q.Principal, q.Control) {
				t.Errorf("%s: %v must not be found", tr.Lab, q)
			}
		}
		for _, f := range tr.Fires {
			if encoded[f.Control] && !found(tr.Lab, f.Principal, f.Control) {
				t.Errorf("%s: %v must be found", tr.Lab, f)
			}
		}
	}

	onLabs := 0
	for lab := range labs {
		onLabs += len(possible[lab])
	}
	if len(got) != wantFindings || onLabs != wantLabs || knownFound != wantKnown {
		t.Errorf("findings %d, on labs %d, known %d; want %d, %d, %d",
			len(got), onLabs, knownFound, wantFindings, wantLabs, wantKnown)
	}
	for _, lab := range slices.Sorted(maps.Keys(possible)) {
		if n := len(possible[lab]); n > 0 {
			t.Logf("%-16s %d", lab, n)
		}
	}
	report.known, report.labs, report.captures = knownFound, onLabs, len(got)
}
