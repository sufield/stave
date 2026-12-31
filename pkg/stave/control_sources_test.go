package stave_test

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sufield/stave/pkg/stave"
)

const (
	bucketSnapshots = "../../examples/public-bucket/observations"
	ownControl      = "CTL.ACME.S3.PUBLICREAD.001"
)

var sourcesTime = time.Date(2026, 1, 15, 0, 0, 0, 0, time.UTC)

// controlFolder is a folder with one control that fires on a public bucket.
func controlFolder(t *testing.T, id string) string {
	t.Helper()
	dir := t.TempDir()
	err := os.WriteFile(filepath.Join(dir, "own.yaml"), []byte(`dsl_version: ctrl.v1
id: `+id+`
name: S3 bucket must not be publicly readable
description: Test control.
domain: exposure
severity: high
type: unsafe_state
classification: state_assertion
applicable_asset_types: [aws_s3_bucket]
unsafe_predicate:
  all:
    - field: properties.storage.access.public_read
      op: eq
      value: true
`), 0o600)
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

// controlsPath is the controls path that the report of cfg names, and the
// controls that it has findings of.
func controlsPath(t *testing.T, cfg stave.Config) (path string, fired map[string]bool) {
	t.Helper()
	out, err := stave.ApplyJSON(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Findings []struct {
			ControlID string `json:"control_id"`
		} `json:"findings"`
		Extensions struct {
			ResolvedPaths struct {
				Controls string `json:"controls"`
			} `json:"resolved_paths"`
		} `json:"extensions"`
	}
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatal(err)
	}
	fired = map[string]bool{}
	for _, f := range doc.Findings {
		fired[f.ControlID] = true
	}
	return doc.Extensions.ResolvedPaths.Controls, fired
}

// The report names the sources that ran, also when it comes from a cache that
// holds the report of other sources.
func TestControlSources_Apply(t *testing.T) {
	const builtin = "CTL.S3.PUBLIC.001"
	own := controlFolder(t, ownControl)
	other := controlFolder(t, "CTL.ACME.OTHER.001")
	cache := t.TempDir()
	t.Setenv("STAVE_DISABLE_ASSESSMENT_CACHE", "")

	for range 2 { // the second time from the cache
		for _, tc := range []struct {
			sources []string
			path    string
			fires   []string
			silent  []string
		}{
			{nil, "", []string{builtin}, []string{ownControl}},
			{[]string{stave.Builtin}, "", []string{builtin}, []string{ownControl}},
			{[]string{own}, own, []string{ownControl}, []string{builtin}},
			{[]string{stave.Builtin, own + "/"}, "builtin," + own, []string{builtin, ownControl}, []string{"CTL.ACME.OTHER.001"}},
			{[]string{stave.Builtin, other}, "builtin," + other, []string{builtin, "CTL.ACME.OTHER.001"}, []string{ownControl}},
			{[]string{own, other}, own + "," + other, []string{ownControl, "CTL.ACME.OTHER.001"}, []string{builtin}},
		} {
			path, fired := controlsPath(t, stave.Config{
				SnapshotsDir: bucketSnapshots, ControlSources: tc.sources, EvalTime: sourcesTime, CacheDir: cache,
			})
			if path != tc.path {
				t.Errorf("%q: the report names %q, want %q", tc.sources, path, tc.path)
			}
			for _, id := range tc.fires {
				if !fired[id] {
					t.Errorf("%q: no finding of %s", tc.sources, id)
				}
			}
			for _, id := range tc.silent {
				if fired[id] {
					t.Errorf("%q: a finding of %s, which isn't in the sources", tc.sources, id)
				}
			}
		}
	}
	// No sources and Builtin are one run, so there are five reports.
	if n := len(filesIn(t, cache)); n != 5 {
		t.Errorf("%d cached reports, want 5", n)
	}
}

// controlCalls calls every function that takes ControlsDir and ControlSources.
func controlCalls(t *testing.T) map[string]func(dir string, sources []string) error {
	return map[string]func(dir string, sources []string) error{
		"Apply": func(dir string, sources []string) error {
			_, err := stave.Apply(t.Context(), stave.Config{SnapshotsDir: bucketSnapshots, ControlsDir: dir, ControlSources: sources})
			return err
		},
		"ExtractFacts": func(dir string, sources []string) error {
			_, err := stave.ExtractFacts(t.Context(), stave.Config{SnapshotsDir: bucketSnapshots, ControlsDir: dir, ControlSources: sources})
			return err
		},
		"Gate": func(dir string, sources []string) error {
			_, err := stave.Gate(t.Context(), stave.GateConfig{
				Policy: stave.GateFailOnOverdueUpcoming, ObservationsDir: bucketSnapshots, ControlsDir: dir, ControlSources: sources,
			})
			return err
		},
		"Readiness": func(dir string, sources []string) error {
			_, err := stave.Readiness(t.Context(), stave.ReadinessOptions{SnapshotsDir: bucketSnapshots, ControlsDir: dir, ControlSources: sources})
			return err
		},
		"Validate": func(dir string, sources []string) error {
			_, err := stave.Validate(t.Context(), stave.ValidateConfig{SnapshotsDir: bucketSnapshots, ControlsDir: dir, ControlSources: sources})
			return err
		},
	}
}

// A control folder that gives no controls is an error, never a run without
// the user's controls.
func TestControlFolder_NoControls(t *testing.T) {
	empty := t.TempDir()
	if err := os.WriteFile(filepath.Join(empty, "README.md"), []byte("no controls"), 0o600); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(empty, "missing")
	for call, run := range controlCalls(t) {
		for folder, says := range map[string]string{empty: "has no controls", missing: "does not exist"} {
			for name, err := range map[string]error{
				"ControlsDir":                 run(folder, nil),
				"ControlSources":              run("", []string{folder}),
				"ControlSources with Builtin": run("", []string{stave.Builtin, folder}),
			} {
				var fixable *stave.FixableError
				if !errors.As(err, &fixable) || !errors.Is(err, stave.ErrNoControls) {
					t.Errorf("%s, %s, %s: %v, want a FixableError that is ErrNoControls", call, name, says, err)
					continue
				}
				for _, want := range []string{"control folder " + folder + " " + says, "expected .yaml files with dsl_version: ctrl.v1"} {
					if !strings.Contains(err.Error(), want) {
						t.Errorf("%s, %s: %q lacks %q", call, name, err, want)
					}
				}
			}
		}
	}
}

// Every function that takes ControlSources rejects the same mistakes, in words
// that a Go caller knows.
func TestControlSources_Errors(t *testing.T) {
	own := controlFolder(t, ownControl)
	calls := controlCalls(t)
	for name, tc := range map[string]struct {
		dir     string
		sources []string
		want    []string
	}{
		"both fields":          {own, []string{stave.Builtin}, []string{"ControlSources", "ControlsDir"}},
		"built-in ID reused":   {"", []string{stave.Builtin, controlFolder(t, "CTL.S3.PUBLIC.001")}, []string{"control CTL.S3.PUBLIC.001 is in both builtin and "}},
		"two folders share ID": {"", []string{own, controlFolder(t, ownControl)}, []string{"control " + ownControl + " is in both " + own + " and "}},
		"the working folder":   {"", []string{stave.Builtin, "."}, []string{"ControlSources", `"."`}},
		"no such folder":       {"", []string{stave.Builtin, "no-such-folder"}, []string{"control folder no-such-folder does not exist"}},
	} {
		for call, run := range calls {
			err := run(tc.dir, tc.sources)
			if err == nil {
				t.Errorf("%s, %s: no error", call, name)
				continue
			}
			text := err.Error()
			var fixable *stave.FixableError
			if errors.As(err, &fixable) {
				text += "\n" + fixable.Fix + "\n" + fixable.Reason
			} else {
				t.Errorf("%s, %s: %v, want a FixableError", call, name, err)
			}
			for _, want := range tc.want {
				if !strings.Contains(text, want) {
					t.Errorf("%s, %s: %q lacks %q", call, name, text, want)
				}
			}
			if strings.Contains(text, "--") {
				t.Errorf("%s, %s: names a command line flag: %q", call, name, text)
			}
		}
	}
}

// Without Controls, the gate evaluates the sources. With Controls, it
// evaluates those only.
func TestControlSources_Gate(t *testing.T) {
	own := controlFolder(t, ownControl)
	overdue := func(cfg stave.GateConfig) int {
		t.Helper()
		cfg.Policy, cfg.ObservationsDir, cfg.EvalTime = stave.GateFailOnOverdueUpcoming, bucketSnapshots, sourcesTime
		r, err := stave.Gate(t.Context(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		return r.OverdueCount
	}
	builtin := overdue(stave.GateConfig{})
	if got := overdue(stave.GateConfig{ControlSources: []string{stave.Builtin, own}}); builtin == 0 || got != builtin+1 {
		t.Errorf("%d overdue with the sources, %d with the built-in controls, want one more", got, builtin)
	}
	if got := overdue(stave.GateConfig{ControlSources: []string{stave.Builtin, own}, Controls: []stave.ControlDefinition{}}); got != 0 {
		t.Errorf("Controls is empty, but %d overdue", got)
	}
}

// Without Controls, the forecast covers the sources. With Controls, it covers
// those only.
func TestControlSources_Readiness(t *testing.T) {
	own := controlFolder(t, ownControl)
	count := func(opts stave.ReadinessOptions) int {
		t.Helper()
		opts.SnapshotsDir = bucketSnapshots
		r, err := stave.Readiness(t.Context(), opts)
		if err != nil {
			t.Fatal(err)
		}
		return len(r.Controls)
	}
	builtin := count(stave.ReadinessOptions{})
	if got := count(stave.ReadinessOptions{ControlSources: []string{stave.Builtin, own}}); builtin == 0 || got != builtin+1 {
		t.Errorf("%d controls with the sources, %d built-in, want one more", got, builtin)
	}
	if got := count(stave.ReadinessOptions{ControlSources: []string{stave.Builtin, own}, Controls: []stave.ControlDefinition{}}); got != 0 {
		t.Errorf("Controls is empty, but the forecast has %d", got)
	}
}

// As in stave lint, only the user's own controls get the warning that a
// control matches nothing.
func TestControlSources_Validate(t *testing.T) {
	builtin, err := stave.Validate(t.Context(), stave.ValidateConfig{SnapshotsDir: bucketSnapshots})
	if err != nil {
		t.Fatal(err)
	}
	merged, err := stave.Validate(t.Context(), stave.ValidateConfig{
		SnapshotsDir: bucketSnapshots, ControlSources: []string{stave.Builtin, controlFolder(t, ownControl)},
	})
	if err != nil {
		t.Fatal(err)
	}
	if merged.ControlsChecked != builtin.ControlsChecked+1 {
		t.Errorf("%d controls checked, want %d", merged.ControlsChecked, builtin.ControlsChecked+1)
	}
	if merged.WarningCount != builtin.WarningCount {
		t.Errorf("%d warnings, %d with the built-in controls alone", merged.WarningCount, builtin.WarningCount)
	}
}

// A chain from ChainsDir can join a user's control with a built-in one. The
// chains in ChainsDir replace the built-in chains.
func TestControlSources_Chain(t *testing.T) {
	const builtin = "CTL.S3.PUBLIC.001"
	chains := t.TempDir()
	if err := os.WriteFile(filepath.Join(chains, "acme.yaml"), []byte(`id: acme_public
name: Public by both controls
description: The user's control and a built-in one fail on one bucket.
controls: [`+ownControl+", "+builtin+`]
escalation_threshold: 2
compound_severity: critical
`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := stave.Config{
		SnapshotsDir:   "../../testdata/e2e/e2e-s3-golden-path/observations",
		ControlSources: []string{stave.Builtin, controlFolder(t, ownControl)},
		EvalTime:       sourcesTime,
	}
	found := func() (ids []string, failing []stave.ControlID) {
		t.Helper()
		a, err := stave.Apply(t.Context(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range a.ChainFindings {
			ids = append(ids, string(c.ChainID))
			failing = append(failing, c.ControlsFailing...)
		}
		return ids, failing
	}
	if ids, _ := found(); len(ids) == 0 || slices.Contains(ids, "acme_public") {
		t.Fatalf("without ChainsDir: chains %q, want built-in ones", ids)
	}
	cfg.ChainsDir = chains
	ids, failing := found()
	if !slices.Equal(ids, []string{"acme_public"}) {
		t.Errorf("chains %q, want only acme_public", ids)
	}
	if len(failing) != 2 || !slices.Contains(failing, ownControl) || !slices.Contains(failing, builtin) {
		t.Errorf("the chain has %q, want the user's control and the built-in one", failing)
	}
}
