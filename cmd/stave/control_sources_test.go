package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/sufield/stave/pkg/stave"
)

// A Go program and the command line get the same report for the same sources:
// findings, chains and undecided controls, to the byte.
func TestControlSourcesMatchLibrary(t *testing.T) {
	if testing.Short() {
		t.Skip("runs the stave binary")
	}
	const fires, undecided = "CTL.ACME.PUBLIC.001", "CTL.ACME.UNREAD.001"
	dir := t.TempDir()
	if err := os.CopyFS(filepath.Join(dir, "obs"), os.DirFS("../../testdata/e2e/e2e-s3-golden-path/observations")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "my-controls"), 0o750); err != nil {
		t.Fatal(err)
	}
	for id, field := range map[string]string{fires: "access.public_read", undecided: "acme_unread"} {
		writeFile(t, filepath.Join(dir, "my-controls", id+".yaml"), []byte(`dsl_version: ctrl.v1
id: `+id+`
name: Name of `+id+`
description: Test control.
domain: exposure
severity: high
classification: state_assertion
type: unsafe_state
applicable_asset_types: [aws_s3_bucket]
unsafe_predicate:
  all:
    - field: properties.storage.`+field+`
      op: eq
      value: true
`))
	}
	t.Chdir(dir)

	cli, code := runStave(t, "apply", "--controls", "builtin,./my-controls", "--observations", "obs",
		"--eval-time", "2026-01-15T00:00:00Z", "--include-atomic", "--format", "json")
	if code != 3 {
		t.Fatalf("exit %d, want 3", code)
	}
	library, err := stave.ApplyJSON(t.Context(), stave.Config{
		SnapshotsDir:   "obs",
		ControlSources: []string{stave.Builtin, "./my-controls"},
		EvalTime:       time.Date(2026, 1, 15, 0, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(cli, library) {
		t.Errorf("the reports differ: %s", firstDifference(string(cli), string(library)))
	}

	// The report has something of each kind to compare.
	type entry struct {
		ControlID string `json:"control_id"`
	}
	var doc struct {
		Findings      []entry           `json:"findings"`
		Indeterminate []entry           `json:"indeterminate"`
		Chains        []json.RawMessage `json:"chain_findings"`
	}
	if err := json.Unmarshal(library, &doc); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(doc.Findings, entry{fires}) || !slices.Contains(doc.Findings, entry{"CTL.S3.PUBLIC.001"}) {
		t.Error("want a finding of the user's control and one of a built-in control")
	}
	if !slices.Contains(doc.Indeterminate, entry{undecided}) || len(doc.Indeterminate) < 2 {
		t.Error("want the user's control and a built-in one undecided")
	}
	if len(doc.Chains) == 0 {
		t.Error("want a chain")
	}
}
