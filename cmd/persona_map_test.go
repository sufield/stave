package cmd

import (
	"bufio"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

// coreCommands is the core persona: the evaluate → understand → gate path
// of the cloud-security engineer. docs-internal/cli-persona-map.md gives
// the reason for each row and the persona of every other command.
var coreCommands = []string{
	"apply", "plan", "lint", "pack", "pack list",
	"explain", "diagnose", "diagnose explain", "diagnose finding", "diagnose report", "diagnose trace",
	"readiness", "bisect", "search", "fingerprint", "fingerprint explain",
	"snapshot", "snapshot compare", "snapshot diff",
	"diff", "ci", "ci gate", "ci baseline", "ci baseline save", "ci baseline check",
	"exempt", "exempt acknowledge", "exempt asset", "exempt except", "exempt lint", "exempt list", "exempt remove",
	"version", "capabilities",
}

const personaMapPath = "../docs-internal/cli-persona-map.md"

var personaRow = regexp.MustCompile("^\\| `([^`]+)` \\|.*\\| ([a-z]+) \\| [^|]* \\|$")

// TestCoreCommandSet makes every new command declare its persona: a
// command the binary registers must have a row in the persona map, and the
// map's core rows must be exactly coreCommands.
func TestCoreCommandSet(t *testing.T) {
	persona := readPersonaMap(t)
	registered := registeredCommandPaths(GetTestRootCmd())

	for _, p := range registered {
		if _, ok := persona[p]; !ok {
			t.Errorf("command %q has no row in %s: add one with its persona (core only if it is on the evaluate → understand → gate path)", p, personaMapPath)
		}
	}
	for p := range persona {
		if !slices.Contains(registered, p) {
			t.Errorf("%s lists %q, which the binary does not register: remove the row", personaMapPath, p)
		}
	}
	var mapCore []string
	for p, who := range persona {
		if who == "core" {
			mapCore = append(mapCore, p)
		}
	}
	want := slices.Sorted(slices.Values(coreCommands))
	slices.Sort(mapCore)
	if !slices.Equal(mapCore, want) {
		t.Errorf("core rows in %s differ from coreCommands:\n map:  %v\n test: %v", personaMapPath, mapCore, want)
	}
}

func readPersonaMap(t *testing.T) map[string]string {
	t.Helper()
	f, err := os.Open(personaMapPath)
	if err != nil {
		t.Fatalf("open persona map: %v", err)
	}
	defer f.Close()
	persona := map[string]string{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if m := personaRow.FindStringSubmatch(sc.Text()); m != nil {
			persona[m[1]] = m[2]
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatalf("read persona map: %v", err)
	}
	if len(persona) == 0 {
		t.Fatalf("no command rows found in %s", personaMapPath)
	}
	return persona
}

// registeredCommandPaths lists every visible command below root, as
// space-separated paths without the binary name.
func registeredCommandPaths(root *cobra.Command) []string {
	var paths []string
	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		for _, sub := range c.Commands() {
			if sub.Hidden || sub.Name() == "help" || sub.Name() == "completion" {
				continue
			}
			paths = append(paths, strings.TrimPrefix(sub.CommandPath(), root.Name()+" "))
			walk(sub)
		}
	}
	walk(root)
	return paths
}
