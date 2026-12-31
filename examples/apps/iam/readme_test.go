package main

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/sufield/stave/pkg/stave"
	"github.com/sufield/transform/iam"
)

// The README says how many of Stave's escalation controls transform decides.
// transform also names controls that Stave doesn't have; they don't count.
func TestREADMECountsControls(t *testing.T) {
	controls, err := stave.BuiltinControls()
	if err != nil {
		t.Fatal(err)
	}
	catalog := map[string]bool{} // each control, and whether transform decides it
	for i := range controls {
		if id := string(controls[i].ID); strings.HasPrefix(id, "CTL.IAM.ESCALATE.") {
			catalog[id] = false
		}
	}
	paths, err := iam.Paths()
	if err != nil {
		t.Fatal(err)
	}
	decided := 0
	for _, p := range paths {
		ids := []string{p.Control}
		if p.Also != nil {
			ids = append(ids, p.Also.Control)
		}
		for _, id := range ids {
			if done, inCatalog := catalog[id]; inCatalog && !done {
				catalog[id] = true
				decided++
			}
		}
	}
	readme, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		fmt.Sprintf("Stave has %d `CTL.IAM.ESCALATE.*` ", len(catalog)),
		fmt.Sprintf("transform decides %d of them", decided),
	} {
		if !strings.Contains(string(readme), want) {
			t.Errorf("README.md doesn't say %q", want)
		}
	}
}
