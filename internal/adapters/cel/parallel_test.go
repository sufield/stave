package cel

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/sufield/stave/internal/core/asset"
	policy "github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/internal/testutil"
	"github.com/sufield/stave/internal/tools/casecontrols"
)

// TestCELParallelEvaluation runs the CEL evaluator against all e2e fixtures
// and reports compile/eval failures. This validates that the CEL compiler
// produces results for all built-in controls.
func TestCELParallelEvaluation(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("skipping: walks all e2e fixtures for parallel CEL evaluation")
	}
	compiler, err := NewCompiler()
	if err != nil {
		t.Fatal(err)
	}

	_, thisFile, _, _ := runtime.Caller(0)
	repoRoot := filepath.Join(filepath.Dir(thisFile), "..", "..", "..")
	fixtureRoot := filepath.Join(repoRoot, "testdata", "e2e")

	cases, err := casecontrols.Load(repoRoot)
	if err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(fixtureRoot)
	if err != nil {
		t.Fatal(err)
	}

	totalChecks := 0
	celOK := 0

	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		name := entry.Name()
		if name == "e2e-04-bad-dsl-version" {
			continue // its control is invalid on purpose, so it can't load
		}
		obsDir := filepath.Join(fixtureRoot, name, "observations")

		if _, err := os.Stat(obsDir); err != nil {
			continue
		}

		t.Run(name, func(t *testing.T) {
			controlDir := t.TempDir()
			if err := cases.Write(filepath.Join(fixtureRoot, name), controlDir); err != nil {
				t.Fatal(err)
			}
			if own, err := os.ReadDir(controlDir); err != nil || len(own) == 0 {
				t.Skipf("runs the built-in controls, has none of its own (%v)", err)
			}
			controls := loadControlsFromDir(t, controlDir)
			snapshots := loadSnapshotsFromDir(t, obsDir)

			for _, snap := range snapshots {
				for _, a := range snap.Assets {
					for _, ctl := range controls {
						if len(ctl.UnsafePredicate.Any) == 0 && len(ctl.UnsafePredicate.All) == 0 {
							continue
						}
						totalChecks++

						cp, compileErr := compiler.Compile(ctl.UnsafePredicate)
						if compileErr != nil {
							t.Errorf("compile failed for control %s: %v", ctl.ID, compileErr)
							continue
						}

						_, evalErr := Evaluate(cp, a, snap.Identities, ctl.Params.Raw())
						if evalErr != nil {
							t.Errorf("eval failed for control %s on asset %s: %v", ctl.ID, a.ID, evalErr)
							continue
						}

						celOK++
					}
				}
			}
		})
	}

	t.Logf("CEL parallel run: %d checks, %d successful", totalChecks, celOK)
	if totalChecks == 0 {
		t.Fatal("expected at least one parallel check")
	}
}

// Thin wrappers around the package-level fixture cache. Multiple
// fixtures share controls/snapshots in the testdata tree, so caching
// at the directory level cuts disk I/O and YAML parsing time
// proportional to fixture-set size.
func loadControlsFromDir(t *testing.T, dir string) []policy.ControlDefinition {
	t.Helper()
	return testutil.LoadControlsFromDir(t, dir)
}

func loadSnapshotsFromDir(t *testing.T, dir string) []asset.Snapshot {
	t.Helper()
	return testutil.LoadSnapshotsFromDir(t, dir)
}
